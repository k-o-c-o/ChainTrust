"""Read the persistent case encryption key from the environment."""
import base64
import binascii
import os

def load_case_key():
    encoded = os.environ.get("CHAINTRUST_CASE_KEY", "")
    try:
        key = base64.b64decode(encoded, validate=True)
    except binascii.Error as exc:
        raise RuntimeError("CHAINTRUST_CASE_KEY must be base64") from exc
    if len(key) != 32:
        raise RuntimeError("Set CHAINTRUST_CASE_KEY to a persistent base64-encoded 32-byte key")
    return key
