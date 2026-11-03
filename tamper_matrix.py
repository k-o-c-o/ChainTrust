# tamper_matrix.py
import sys
import tempfile
from pathlib import Path

from audit_chain import (
    append_record, anchor_chain_head, load_records, save_records,
    calculate_record_hash, canonical_json, sign_hash,
    verify_chain, verify_against_anchors, verify_signatures,
    GENESIS_HASH, PRIVATE_KEY_PATH,
)

VERDICTS = [
    {"evidence_id": "case1.raw", "evidence_hash": "a" * 64, "classification": "Benign",
     "confidence": 0.95, "integrity_status": "PASS", "anomaly_findings": [], "trust_score": 98.0},
    {"evidence_id": "case2.raw", "evidence_hash": "b" * 64, "classification": "Ransomware",
     "confidence": 0.59, "integrity_status": "PASS", "anomaly_findings": [], "trust_score": 85.4},
    {"evidence_id": "case3.raw", "evidence_hash": "c" * 64, "classification": "Trojan",
     "confidence": 0.58, "integrity_status": "PASS", "anomaly_findings": ["Low confidence"], "trust_score": 63.2},
    {"evidence_id": "case4.raw", "evidence_hash": "d" * 64, "classification": "Spyware",
     "confidence": 0.77, "integrity_status": "UNVERIFIED", "anomaly_findings": [], "trust_score": 45.1},
]


def build_clean(workdir):
    log = str(workdir / "audit_log.json")
    anchors = str(workdir / "chain_anchors.log")
    for verdict in VERDICTS:
        append_record(dict(verdict), path=log)
        anchor_chain_head(path=log, anchor_path=anchors)
    return log, anchors


def rewrite_chain(records, sign=False):
    previous = GENESIS_HASH
    for r in records:
        r["previous_hash"] = previous
        r["record_hash"] = calculate_record_hash(r)
        if sign:
            r["signature"] = sign_hash(r["record_hash"])
        previous = r["record_hash"]


def forge_anchors(records, anchors):
    with open(anchors, "w", encoding="utf-8") as f:
        for i, r in enumerate(records, start=1):
            f.write(canonical_json({
                "timestamp": "forged",
                "record_count": i,
                "head_hash": r["record_hash"],
            }) + "\n")


def clean(log, anchors):
    pass


def edit_one_field(log, anchors):
    recs = load_records(log)
    recs[1]["trust_score"] = 99.0
    save_records(recs, log)


def rewrite_whole_chain(log, anchors):
    recs = load_records(log)
    recs[1]["trust_score"] = 99.0
    rewrite_chain(recs)
    save_records(recs, log)


def rewrite_and_forge_anchors(log, anchors):
    recs = load_records(log)
    recs[1]["trust_score"] = 99.0
    rewrite_chain(recs)
    save_records(recs, log)
    forge_anchors(recs, anchors)


def delete_middle_record(log, anchors):
    recs = load_records(log)
    del recs[1]
    save_records(recs, log)


def reorder_records(log, anchors):
    recs = load_records(log)
    recs[1], recs[2] = recs[2], recs[1]
    save_records(recs, log)


def truncate_or_rollback(log, anchors):
    recs = load_records(log)
    save_records(recs[:2], log)


def delete_anchors_and_rewrite(log, anchors):
    rewrite_whole_chain(log, anchors)
    Path(anchors).unlink()


def stolen_key_anchors_writable(log, anchors):
    recs = load_records(log)
    recs[1]["trust_score"] = 99.0
    rewrite_chain(recs, sign=True)
    save_records(recs, log)
    forge_anchors(recs, anchors)


def stolen_key_anchors_protected(log, anchors):
    recs = load_records(log)
    recs[1]["trust_score"] = 99.0
    rewrite_chain(recs, sign=True)
    save_records(recs, log)


# (name, attack function, is_control)
SCENARIOS = [
    ("No tampering (control)", clean, True),
    ("Edit one field", edit_one_field, False),
    ("Delete a middle record", delete_middle_record, False),
    ("Reorder records", reorder_records, False),
    ("Truncate last records / roll back", truncate_or_rollback, False),
    ("Rewrite whole chain", rewrite_whole_chain, False),
    ("Delete anchor file and rewrite chain", delete_anchors_and_rewrite, False),
    ("Rewrite chain and forge anchors", rewrite_and_forge_anchors, False),
    ("Stolen key, anchors protected", stolen_key_anchors_protected, False),
    ("Stolen key, anchors writable", stolen_key_anchors_writable, False),
]


def run_scenario(attack):
    with tempfile.TemporaryDirectory() as tmp:
        log, anchors = build_clean(Path(tmp))
        attack(log, anchors)
        chain = verify_chain(path=log)
        anch = verify_against_anchors(path=log, anchor_path=anchors)
        sigs = verify_signatures(path=log)
    return [not chain["valid"], not anch["valid"], not sigs["valid"]]


def label(flagged, is_control):
    if is_control:
        return "FALSE ALARM" if flagged else "clear"
    return "Detected" if flagged else "Missed"


def main():
    if not PRIVATE_KEY_PATH.exists():
        sys.exit("Signing keys not found. Run generate_signing_keys() first.")

    latex = "--latex" in sys.argv
    rows = []
    for name, attack, is_control in SCENARIOS:
        flags = run_scenario(attack)
        cells = [label(f, is_control) for f in flags]
        overall = "-" if is_control else ("Detected" if any(flags) else "Missed")
        rows.append((name, cells, overall))

    if latex:
        for name, cells, overall in rows:
            print(f"{name} & " + " & ".join(cells) + f" & {overall} \\\\")
        return

    width = max(len(r[0]) for r in rows) + 2
    header = f"{'Scenario':<{width}}{'Chain':<14}{'Anchors':<14}{'Signatures':<14}{'Any layer'}"
    print(header)
    print("-" * len(header))
    for name, cells, overall in rows:
        print(f"{name:<{width}}{cells[0]:<14}{cells[1]:<14}{cells[2]:<14}{overall}")


if __name__ == "__main__":
    main()
