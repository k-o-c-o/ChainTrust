"""Focused encrypted case integration checks (stdlib unittest)."""
import base64
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from audit_chain import generate_signing_keys, load_records, save_records
from case_store import record_case, retrieve_case


class CaseEncryptionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.previous_cwd = os.getcwd()
        os.chdir(self.temp.name)
        generate_signing_keys()
        self.key = base64.b64encode(os.urandom(32)).decode("ascii")
        self.env = patch.dict(os.environ, {"CHAINTRUST_CASE_KEY": self.key})
        self.env.start()
        self.evidence = b"forensic evidence\x00secret"
        self.features = b'{"pslist.nproc": 3}'
        self.verdict = {"evidence_id": "sample.raw",
                        "evidence_hash": hashlib.sha256(self.evidence).hexdigest(),
                        "classification": "Benign", "confidence": 0.95,
                        "integrity_status": "PASS", "anomaly_findings": [],
                        "trust_score": 98.0}

    def tearDown(self):
        self.env.stop()
        os.chdir(self.previous_cwd)
        self.temp.cleanup()

    def record(self):
        return record_case(self.verdict, self.evidence, self.features, "sample.raw")

    def test_signed_round_trip_and_no_plaintext_file(self):
        record = self.record()
        evidence, features, filename, recovered = retrieve_case(record["case_id"])
        self.assertEqual((evidence, features, filename),
                         (self.evidence, self.features, "sample.raw"))
        self.assertEqual(recovered["record_hash"], record["record_hash"])
        self.assertNotIn(self.evidence, next(Path("secure_cases").glob("*.ct")).read_bytes())

    def test_wrong_key_fails(self):
        record = self.record()
        with patch.dict(os.environ, {"CHAINTRUST_CASE_KEY":
                      base64.b64encode(os.urandom(32)).decode("ascii")}):
            with self.assertRaisesRegex(ValueError, "authentication failed"):
                retrieve_case(record["case_id"])

    def test_ciphertext_change_fails(self):
        record = self.record()
        path = Path("secure_cases") / (record["case_id"] + ".ct")
        envelope = json.loads(path.read_bytes())
        envelope["ciphertext"] = envelope["ciphertext"][:-4] + "AAAA"
        path.write_text(json.dumps(envelope))
        with self.assertRaisesRegex(ValueError, "differs from the signed"):
            retrieve_case(record["case_id"])

    def test_wrong_case_id_fails(self):
        record = self.record()
        with self.assertRaises((ValueError, FileNotFoundError)):
            retrieve_case("0" * 32 if record["case_id"] != "0" * 32 else "1" * 32)

    def test_audit_rewrite_fails_before_decryption(self):
        record = self.record()
        records = load_records()
        records[0]["evidence_hash"] = "0" * 64
        save_records(records)
        with self.assertRaisesRegex(ValueError, "Audit verification failed"):
            retrieve_case(record["case_id"])

    def test_new_record_rejected_after_audit_tamper(self):
        self.record()
        records = load_records()
        records[0]["trust_score"] = 0
        save_records(records)
        with self.assertRaisesRegex(ValueError, "Audit verification failed"):
            self.record()
        self.assertEqual(len(list(Path("secure_cases").glob("*.ct"))), 1)


if __name__ == "__main__":
    unittest.main()
