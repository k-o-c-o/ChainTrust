'''import json

from audit_chain import append_record, verify_chain


def sample_verdict(evidence_id):
    return {
        "evidence_id": evidence_id,
        "evidence_hash": "a" * 64,
        "classification": "Ransomware",
        "confidence": 0.95,
        "integrity_status": "Verified",
        "anomaly_findings": [],
        "trust_score": 95
    }


def test_empty_chain_is_valid(tmp_path):
    path = tmp_path / "audit_log.json"

    result = verify_chain(path)

    assert result["valid"] is True
    assert result["records_checked"] == 0


def test_appending_records_creates_valid_chain(tmp_path):
    path = tmp_path / "audit_log.json"

    append_record(sample_verdict("E001"), path)
    append_record(sample_verdict("E002"), path)

    result = verify_chain(path)

    assert result["valid"] is True
    assert result["records_checked"] == 2


def test_tampering_is_detected(tmp_path):
    path = tmp_path / "audit_log.json"

    append_record(sample_verdict("E001"), path)
    append_record(sample_verdict("E002"), path)

    with path.open("r", encoding="utf-8") as file:
        records = json.load(file)

    records[0]["classification"] = "Benign"

    with path.open("w", encoding="utf-8") as file:
        json.dump(records, file, indent=2)

    result = verify_chain(path)

    assert result["valid"] is False
    assert any("record hash mismatch" in error for error in result["errors"])
'''

import json

from audit_chain import append_record, verify_chain


def sample_verdict(evidence_id):
    return {
        "evidence_id": evidence_id,
        "evidence_hash": "a" * 64,
        "classification": "Ransomware",
        "confidence": 0.95,
        "integrity_status": "Verified",
        "anomaly_findings": [],
        "trust_score": 95
    }


def read_records(path):
    with path.open("r", encoding="utf-8") as file:
        return json.load(file)


def write_records(path, records):
    with path.open("w", encoding="utf-8") as file:
        json.dump(records, file, indent=2)


def test_empty_chain_is_valid(tmp_path):
    path = tmp_path / "audit_log.json"

    result = verify_chain(path)

    assert result["valid"] is True
    assert result["records_checked"] == 0


def test_appending_records_creates_valid_chain(tmp_path):
    path = tmp_path / "audit_log.json"

    append_record(sample_verdict("E001"), path)
    append_record(sample_verdict("E002"), path)

    result = verify_chain(path)

    assert result["valid"] is True
    assert result["records_checked"] == 2


def test_tampering_with_verdict_is_detected(tmp_path):
    path = tmp_path / "audit_log.json"

    append_record(sample_verdict("E001"), path)
    append_record(sample_verdict("E002"), path)

    records = read_records(path)
    records[0]["classification"] = "Benign"
    write_records(path, records)

    result = verify_chain(path)

    assert result["valid"] is False
    assert any(
        "record hash mismatch" in error
        for error in result["errors"]
    )


def test_modified_previous_hash_is_detected(tmp_path):
    path = tmp_path / "audit_log.json"

    append_record(sample_verdict("E001"), path)
    append_record(sample_verdict("E002"), path)

    records = read_records(path)
    records[1]["previous_hash"] = "f" * 64
    write_records(path, records)

    result = verify_chain(path)

    assert result["valid"] is False
    assert any(
        "previous hash mismatch" in error
        for error in result["errors"]
    )


def test_deleted_middle_record_is_detected(tmp_path):
    path = tmp_path / "audit_log.json"

    append_record(sample_verdict("E001"), path)
    append_record(sample_verdict("E002"), path)
    append_record(sample_verdict("E003"), path)

    records = read_records(path)
    del records[1]
    write_records(path, records)

    result = verify_chain(path)

    assert result["valid"] is False


def test_modified_last_record_is_detected(tmp_path):
    path = tmp_path / "audit_log.json"

    append_record(sample_verdict("E001"), path)
    append_record(sample_verdict("E002"), path)

    records = read_records(path)
    records[-1]["trust_score"] = 10
    write_records(path, records)

    result = verify_chain(path)

    assert result["valid"] is False
    assert any(
        "record hash mismatch" in error
        for error in result["errors"]
    )


def test_appending_multiple_records_preserves_chain(tmp_path):
    path = tmp_path / "audit_log.json"

    for i in range(1, 6):
        append_record(sample_verdict(f"E{i:03}"), path)

    result = verify_chain(path)

    assert result["valid"] is True
    assert result["records_checked"] == 5

