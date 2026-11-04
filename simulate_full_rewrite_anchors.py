# simulate_rewrite_with_anchors.py
from audit_chain import (
    load_records, save_records, calculate_record_hash, canonical_json,
    verify_chain, verify_against_anchors, verify_signatures, GENESIS_HASH
)

records = load_records("audit_log.json")
records[0]["trust_score"] = 99.0

previous = GENESIS_HASH
for r in records:
    r["previous_hash"] = previous
    r["record_hash"] = calculate_record_hash(r)
    previous = r["record_hash"]

save_records(records, "audit_log.json")

with open("chain_anchors.log", "w", encoding="utf-8") as f:
    for i, r in enumerate(records, start=1):
        f.write(canonical_json({
            "timestamp": "forged",
            "record_count": i,
            "head_hash": r["record_hash"],
        }) + "\n")

print("verify_chain:          ", verify_chain())
print("verify_against_anchors:", verify_against_anchors())
print("verify_signatures:     ", verify_signatures())
