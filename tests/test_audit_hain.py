import json
import os
import pytest
from audit_chain import append_record, verify_chain, load_records, save_records

TEST_LOG = "test_audit_log_tamper.json"


def setup_three_records():
    if os.path.exists(TEST_LOG):
        os.remove(TEST_LOG)

    verdicts = [
        {"evidence_id": "evidence1.raw", "classification": "Benign", "confidence": 0.95, "trust_score": 90},
        {"evidence_id": "evidence2.raw", "classification": "Ransomware", "confidence": 0.80, "trust_score": 75},
        {"evidence_id": "evidence3.raw", "classification": "Trojan", "confidence": 0.60, "trust_score": 55},
    ]
    for v in verdicts:
        append_record(v, path=TEST_LOG)


def test_chain_valid_before_tampering():
    setup_three_records()
    result = verify_chain(path=TEST_LOG)
    assert result["valid"] is True
    assert result["records_checked"] == 3
    os.remove(TEST_LOG)


def test_record_deletion_detected():
    setup_three_records()

    records = load_records(TEST_LOG)
    del records[1]  # delete the middle record
    save_records(records, TEST_LOG)

    result = verify_chain(path=TEST_LOG)
    assert result["valid"] is False
    assert len(result["errors"]) > 0

    os.remove(TEST_LOG)


def test_record_reordering_detected():
    setup_three_records()

    records = load_records(TEST_LOG)
    records[0], records[1] = records[1], records[0]  # swap order
    save_records(records, TEST_LOG)

    result = verify_chain(path=TEST_LOG)
    assert result["valid"] is False
    assert len(result["errors"]) > 0

    os.remove(TEST_LOG)


def test_first_invalid_record_localized():
    """Confirm the error correctly identifies WHICH record broke, not just that something did."""
    setup_three_records()

    records = load_records(TEST_LOG)
    records[1]["trust_score"] = 999  # tamper with record 2 only
    save_records(records, TEST_LOG)

    result = verify_chain(path=TEST_LOG)
    assert result["valid"] is False
    assert "Record 2" in result["errors"][0] or "2" in result["errors"][0]

    os.remove(TEST_LOG)
