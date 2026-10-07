import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
import os
import pytest

GENESIS_HASH = "0" * 64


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
        if key != "record_hash"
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
    



