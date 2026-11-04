import hashlib
from pathlib import Path


def calculate_sha256(file_path, chunk_size=8192):
    """
    Calculate the SHA-256 hash of an evidence file.

    Parameters:
        file_path: Path to the evidence file.
        chunk_size: Number of bytes read at a time.

    Returns:
        SHA-256 hash as a hexadecimal string.
    """

    path = Path(file_path)

    if not path.is_file():
        raise FileNotFoundError(f"Evidence file not found: {file_path}")

    sha256 = hashlib.sha256()

    with path.open("rb") as file:
        while chunk := file.read(chunk_size):
            sha256.update(chunk)

    return sha256.hexdigest()


def verify_evidence_bytes(data, display_name, reference_hash=None):
    """Verify the exact uploaded bytes without creating a plaintext temp file."""
    evidence_hash = hashlib.sha256(data).hexdigest()
    status = ("UNVERIFIED" if not reference_hash else
              "PASS" if evidence_hash == reference_hash.strip().lower() else "FAIL")
    return {"file_path": display_name, "evidence_hash": evidence_hash,
            "reference_hash": reference_hash, "integrity_status": status}


def verify_evidence(file_path, reference_hash=None):
    """
    Calculate the evidence hash and optionally compare it
    with a trusted reference hash.

    Returns:
        Dictionary containing evidence hash,
        reference hash and integrity status.
    """

    evidence_hash = calculate_sha256(file_path)

    if reference_hash is None:
        integrity_status = "UNVERIFIED"
    elif evidence_hash.lower() == reference_hash.strip().lower():
        integrity_status = "PASS"
    else:
        integrity_status = "FAIL"

    return {
        "file_path": str(file_path),
        "evidence_hash": evidence_hash,
        "reference_hash": reference_hash,
        "integrity_status": integrity_status
    }
