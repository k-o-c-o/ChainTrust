"""Authenticated, versioned encryption for stored ChainTrust case uploads."""
import base64
import binascii
import json
import os
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VERSION = 1
MAX_UPLOAD_BYTES = 25 * 1024 * 1024

def _encode(value):
    return base64.b64encode(value).decode("ascii")

def _decode(value):
    if not isinstance(value, str):
        raise ValueError("Invalid encrypted case format")
    return base64.b64decode(value, validate=True)

def _aad(case_id):
    return f"ChainTrust:case:v{VERSION}:{case_id}".encode("ascii")

def encrypt_case(evidence, features, filename, case_id, key):
    """Encrypt both uploads and filename into a versioned envelope."""
    if len(key) != 32:
        raise ValueError("AES-256-GCM needs a 32-byte key")
    if len(evidence) > MAX_UPLOAD_BYTES or len(features) > MAX_UPLOAD_BYTES:
        raise ValueError("Each upload must be at most 25 MiB")
    if not isinstance(filename, str) or len(filename) > 255:
        raise ValueError("Invalid evidence filename")
    payload = json.dumps({"evidence": _encode(evidence),
                          "features": _encode(features), "filename": filename},
                         separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, payload, _aad(case_id))
    return json.dumps({"version": VERSION, "case_id": case_id,
                       "nonce": _encode(nonce), "ciphertext": _encode(ciphertext)},
                      separators=(",", ":"), sort_keys=True).encode("utf-8")

def decrypt_case(envelope, case_id, key):
    """Authenticate before returning any plaintext."""
    if len(key) != 32:
        raise ValueError("AES-256-GCM needs a 32-byte key")
    try:
        data = json.loads(envelope)
        if data["version"] != VERSION or data["case_id"] != case_id:
            raise ValueError("Encrypted case metadata mismatch")
        nonce, ciphertext = _decode(data["nonce"]), _decode(data["ciphertext"])
        if len(nonce) != 12:
            raise ValueError("Invalid encrypted case nonce")
        payload = json.loads(AESGCM(key).decrypt(nonce, ciphertext, _aad(case_id)))
        evidence, features = _decode(payload["evidence"]), _decode(payload["features"])
        if len(evidence) > MAX_UPLOAD_BYTES or len(features) > MAX_UPLOAD_BYTES:
            raise ValueError("Decrypted case exceeds size limit")
        if not isinstance(payload["filename"], str):
            raise ValueError("Invalid encrypted filename")
        return evidence, features, payload["filename"]
    except (InvalidTag, KeyError, TypeError, UnicodeError, json.JSONDecodeError,
            binascii.Error) as exc:
        raise ValueError("Case decryption or authentication failed") from exc
