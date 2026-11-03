# simulate_full_rewrite.py
from audit_chain import (
    load_records, save_records, calculate_record_hash,
    verify_chain, verify_against_anchors, GENESIS_HASH
)

records = load_records("audit_log.json")
records[0]["trust_score"] = 99.0  # the tampering

previous = GENESIS_HASH
for r in records:
    r["previous_hash"] = previous
    r["record_hash"] = calculate_record_hash(r)
    previous = r["record_hash"]

save_records(records, "audit_log.json")

print("verify_chain:          ", verify_chain())
print("verify_against_anchors:", verify_against_anchors())
