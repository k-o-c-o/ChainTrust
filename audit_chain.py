#stores the verdict, links records and verifies chain

import hashlib
#contains functions for SHA-256
import json
#converts python to json and vice-versa
from datetime import datetime, timezone
from pathlib import Path

#to store the previous hash of first record in audit chain
GENESIS_HASH = "0" * 64


#to consistently map data to json
def canonical_json(data):
    return json.dumps(
        data,
        sort_keys=True, #sort in ascending
        separators=(",", ":"),
        ensure_ascii=False, # preserve ascii
        allow_nan=False
    )

#calculates record hash
def calculate_record_hash(record):
    payload = {
        key: value
        for key, value in record.items()
        if key != "record_hash"   # removes record hash to avoid circular dependency
    }
    serialized = canonical_json(payload).encode("utf-8")
    return hashlib.sha256(serialized).hexdigest() # SHA-256 digest 

#loads entire audit chain and validates if it is a list of dictionaries
def load_records(path="audit_log.json"):
    audit_path = Path(path)

    if not audit_path.exists():
        return []

    with audit_path.open("r", encoding="utf-8") as file:
        records = json.load(file)

    if not isinstance(records, list):
        raise ValueError("Audit log must contain a JSON list.")

    return records


#writes to audit_log.json
def save_records(records, path="audit_log.json"):
    audit_path = Path(path)
    audit_path.parent.mkdir(parents=True, exist_ok=True)

    with audit_path.open("w", encoding="utf-8") as file:
        json.dump(records, file, indent=2, ensure_ascii=False)

#appending record to audit_chain
def append_record(verdict, path="audit_log.json"):
    records = load_records(path)# loads all records

    record = dict(verdict) # copy verdict as a dictionary
    record.pop("previous_hash", None) #removes previous data if present
    record.pop("record_hash", None) 

    record["timestamp"] = datetime.now(timezone.utc).isoformat() # calculate timestamp for when verdict was added to chain

    previous_hash = (
        records[-1]["record_hash"] if records else GENESIS_HASH   #get previous hash 
    )
    record["previous_hash"] = previous_hash   # store previous_hash in field
    record["record_hash"] = calculate_record_hash(record)   # calculates record_hash

    records.append(record) #appends record
    save_records(records, path)

    return record


#verifies audit_chain
def verify_chain(path="audit_log.json"):
    records = load_records(path)
    errors = []
    expected_previous_hash = GENESIS_HASH

    for index, record in enumerate(records):
        record_number = index + 1

        #checks if each record is a dictionary
        if not isinstance(record, dict):
            errors.append(
                f"Record {record_number}: invalid record format."
            )
            break

        #previous hash mismatch indicating potential tampering
        if record.get("previous_hash") != expected_previous_hash:
            errors.append(
                f"Record {record_number}: previous hash mismatch."
            )

        #gets stored hash and checks if it is a string and if it exists.
        stored_hash = record.get("record_hash")
        if not isinstance(stored_hash, str):
            errors.append(
                f"Record {record_number}: missing record hash."
            )
            break

        #recalculate record hash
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