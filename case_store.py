"""Store encrypted uploads and bind each file to a signed audit record."""
import hashlib
import os
import re
import secrets
from pathlib import Path
from audit_chain import (append_record, anchor_chain_head, load_records,
                         verify_chain, verify_against_anchors, verify_signatures)
from encryption_secure import VERSION, decrypt_case, encrypt_case
from key_config import load_case_key

CASE_ID_RE = re.compile(r"[0-9a-f]{32}\Z")

def _checked_path(case_id, storage):
    if not isinstance(case_id, str) or not CASE_ID_RE.fullmatch(case_id):
        raise ValueError("Invalid case ID")
    return Path(storage) / f"{case_id}.ct"

def verify_audit_state(log_path="audit_log.json", anchor_path="chain_anchors.log"):
    records = load_records(log_path)
    for result in (verify_chain(log_path), verify_signatures(log_path)):
        if not result["valid"]:
            raise ValueError("Audit verification failed: " + "; ".join(result["errors"]))
    if records:
        result = verify_against_anchors(log_path, anchor_path)
        if not result["valid"]:
            raise ValueError("Anchor verification failed: " + "; ".join(result["errors"]))
    return records

def record_case(verdict, evidence, features, filename, *,
                log_path="audit_log.json", anchor_path="chain_anchors.log",
                storage="secure_cases"):
    """Encrypt, sign the envelope digest in the audit record, then anchor."""
    key = load_case_key()
    verify_audit_state(log_path, anchor_path)
    if hashlib.sha256(evidence).hexdigest() != verdict.get("evidence_hash"):
        raise ValueError("Verdict evidence hash does not match uploaded bytes")
    case_id = secrets.token_hex(16)
    path = _checked_path(case_id, storage)
    envelope = encrypt_case(evidence, features, filename, case_id, key)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as output:
            output.write(envelope)
            output.flush()
            os.fsync(output.fileno())
        enriched = dict(verdict, case_id=case_id, encryption_version=VERSION,
                        ciphertext_sha256=hashlib.sha256(envelope).hexdigest())
        record = append_record(enriched, path=log_path)
    except Exception:
        # A write can fail after its record reaches disk. Keep the associated
        # ciphertext if the signed record already references it.
        try:
            recorded = any(isinstance(r, dict) and r.get("case_id") == case_id
                           for r in load_records(log_path))
        except Exception:
            recorded = True  # Uncertain state: preserve evidence for recovery.
        if not recorded:
            path.unlink(missing_ok=True)
        raise
    # Retain the encrypted file if anchoring fails: its signed record exists.
    anchor_chain_head(path=log_path, anchor_path=anchor_path)
    return record

def retrieve_case(case_id, *, log_path="audit_log.json",
                  anchor_path="chain_anchors.log", storage="secure_cases"):
    """Return authenticated evidence, feature JSON, filename and record."""
    path = _checked_path(case_id, storage)
    records = verify_audit_state(log_path, anchor_path)
    matches = [r for r in records if r.get("case_id") == case_id]
    if len(matches) != 1:
        raise ValueError("Case ID is absent or duplicated in the signed audit log")
    record = matches[0]
    envelope = path.read_bytes()
    if hashlib.sha256(envelope).hexdigest() != record.get("ciphertext_sha256"):
        raise ValueError("Stored encrypted file differs from the signed audit record")
    evidence, features, filename = decrypt_case(envelope, case_id, load_case_key())
    if hashlib.sha256(evidence).hexdigest() != record.get("evidence_hash"):
        raise ValueError("Decrypted evidence differs from the signed audit record")
    return evidence, features, filename, record
