import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
import os
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature

GENESIS_HASH = "0" * 64

KEY_DIR = Path("keys")
PRIVATE_KEY_PATH = KEY_DIR / "signing_private.pem"
PUBLIC_KEY_PATH = KEY_DIR / "signing_public.pem"


def generate_signing_keys():
    """One-time setup: create an Ed25519 keypair."""
    if PRIVATE_KEY_PATH.exists():
        raise FileExistsError("Signing keys already exist; refusing to overwrite.")

    KEY_DIR.mkdir(exist_ok=True)
    private_key = Ed25519PrivateKey.generate()

    PRIVATE_KEY_PATH.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    PRIVATE_KEY_PATH.chmod(0o600)

    PUBLIC_KEY_PATH.write_bytes(
        private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )


def sign_hash(record_hash, private_key_path=PRIVATE_KEY_PATH):
    private_key = serialization.load_pem_private_key(
        Path(private_key_path).read_bytes(), password=None
    )
    return private_key.sign(record_hash.encode("utf-8")).hex()

def canonical_json(data):
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False
    )



def calculate_record_hash(record):
    payload = {
        key: value
        for key, value in record.items()
        if key not in ("record_hash", "signature")
    }
    serialized = canonical_json(payload).encode("utf-8")
    return hashlib.sha256(serialized).hexdigest()

def load_records(path="audit_log.json"):
    audit_path = Path(path)

    if not audit_path.exists():
        return []

    with audit_path.open("r", encoding="utf-8") as file:
        records = json.load(file)

    if not isinstance(records, list):
        raise ValueError("Audit log must contain a JSON list.")

    return records


def save_records(records, path="audit_log.json"):
    audit_path = Path(path)
    audit_path.parent.mkdir(parents=True, exist_ok=True)

    with audit_path.open("w", encoding="utf-8") as file:
        json.dump(records, file, indent=2, ensure_ascii=False)


def append_record(verdict, path="audit_log.json"):
    if not PRIVATE_KEY_PATH.exists():
        raise FileNotFoundError("Signing private key is required for new records")
    records = load_records(path)

    record = dict(verdict)
    record.pop("previous_hash", None)
    record.pop("record_hash", None)

    record["timestamp"] = datetime.now(timezone.utc).isoformat()

    previous_hash = (
        records[-1]["record_hash"] if records else GENESIS_HASH
    )
    record["previous_hash"] = previous_hash
    record["record_hash"] = calculate_record_hash(record)

    record["signature"] = sign_hash(record["record_hash"])

    records.append(record)
    save_records(records, path)

    return record


def verify_chain(path="audit_log.json"):
    records = load_records(path)
    errors = []
    expected_previous_hash = GENESIS_HASH

    for index, record in enumerate(records):
        record_number = index + 1

        if not isinstance(record, dict):
            errors.append(
                f"Record {record_number}: invalid record format."
            )
            break

        if record.get("previous_hash") != expected_previous_hash:
            errors.append(
                f"Record {record_number}: previous hash mismatch."
            )

        stored_hash = record.get("record_hash")

        if not isinstance(stored_hash, str):
            errors.append(
                f"Record {record_number}: missing record hash."
            )
            break

        try:
            calculated_hash = calculate_record_hash(record)
        except (TypeError, ValueError):
            errors.append(
                f"Record {record_number}: invalid record data."
            )
            break

        if stored_hash != calculated_hash:
            errors.append(
                f"Record {record_number}: record hash mismatch."
            )

        expected_previous_hash = stored_hash

    return {
        "valid": len(errors) == 0,
        "records_checked": len(records),
        "errors": errors
    }

def anchor_chain_head(path="audit_log.json", anchor_path="chain_anchors.log"):
    """Append the current chain head to an external anchor file."""
    records = load_records(path)
    if not records:
        return None

    anchor = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "record_count": len(records),
        "head_hash": records[-1]["record_hash"],
    }

    with open(anchor_path, "a", encoding="utf-8") as f:
        f.write(canonical_json(anchor) + "\n")

    return anchor


def load_anchors(anchor_path="chain_anchors.log"):
    anchor_file = Path(anchor_path)
    if not anchor_file.exists():
        return []

    anchors = []
    with anchor_file.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                anchors.append(json.loads(line))
    return anchors


def verify_against_anchors(path="audit_log.json", anchor_path="chain_anchors.log"):
    """Check that the current log still agrees with every anchored head."""
    records = load_records(path)
    errors = []

    try:
        anchors = load_anchors(anchor_path)
    except (json.JSONDecodeError, KeyError):
        return {
            "valid": False,
            "anchors_checked": 0,
            "errors": ["Anchor file is corrupted or unreadable."],
        }

    if not anchors:
        return {
            "valid": False,
            "anchors_checked": 0,
            "errors": ["No anchors recorded; nothing to verify against."],
        }

    for i, anchor in enumerate(anchors, start=1):
        count = anchor["record_count"]

        if len(records) < count:
            errors.append(
                f"Anchor {i}: log has {len(records)} records but "
                f"{count} were anchored (truncation or deletion)."
            )
            continue

        if records[count - 1].get("record_hash") != anchor["head_hash"]:
            errors.append(
                f"Anchor {i}: record {count} does not match the anchored "
                f"head hash (chain was rewritten)."
            )

    return {
        "valid": len(errors) == 0,
        "anchors_checked": len(anchors),
        "errors": errors,
    }

def verify_signatures(path="audit_log.json", public_key_path=PUBLIC_KEY_PATH):
    records = load_records(path)
    errors = []

    try:
        public_key = serialization.load_pem_public_key(
            Path(public_key_path).read_bytes()
        )
    except (FileNotFoundError, ValueError):
        return {
            "valid": False,
            "records_checked": 0,
            "errors": ["Public key missing or unreadable."],
        }

    for index, record in enumerate(records):
        n = index + 1

        if not isinstance(record, dict) or not isinstance(record.get("signature"), str):
            errors.append(f"Record {n}: missing signature.")
            continue

        try:
            recalculated = calculate_record_hash(record)
            public_key.verify(
                bytes.fromhex(record["signature"]),
                recalculated.encode("utf-8"),
            )
        except (InvalidSignature, ValueError, TypeError):
            errors.append(f"Record {n}: invalid signature.")

    return {
        "valid": len(errors) == 0,
        "records_checked": len(records),
        "errors": errors,
    }

