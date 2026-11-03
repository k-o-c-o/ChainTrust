from pathlib import Path
from evidence import verify_evidence_bytes
from trustscore import calculate_trust_score
from audit_chain import verify_chain
from case_store import record_case


def main():
    print("=" * 50)
    print("       ChainTrust - Forensic Verdict System")
    print("=" * 50)

    # Step 1: Evidence input
    file_path = input("\nEnter evidence file path: ").strip()

    reference_hash = input(
        "Enter reference SHA-256 hash "
        "(press Enter if unavailable): "
    ).strip()

    if reference_hash == "":
        reference_hash = None

    # Step 2: Evidence integrity verification
    evidence_bytes = Path(file_path).read_bytes()
    evidence_result = verify_evidence_bytes(evidence_bytes, Path(file_path).name,
                                             reference_hash)

    print("\nEvidence Verification")
    print("---------------------")
    print(f"Evidence Hash    : {evidence_result['evidence_hash']}")
    print(f"Reference Hash   : {evidence_result['reference_hash']}")
    print(f"Integrity Status : {evidence_result['integrity_status']}")

    # Temporary ML inputs
    # These will later come from Person 1's ML module.
    classification = input(
        "\nEnter ML classification: "
    ).strip()

    confidence = float(
        input("Enter ML confidence (0.0 - 1.0): ").strip()
    )

    anomaly_input = input(
        "Was an anomaly detected? (yes/no): "
    ).strip().lower()

    anomaly_detected = anomaly_input == "yes"

    # Step 3: Calculate Evidence Trust Score
    trust_result = calculate_trust_score(
        integrity_status=evidence_result["integrity_status"],
        confidence=confidence,
        anomaly_detected=anomaly_detected
    )

    print("\nTrust Assessment")
    print("----------------")
    print(f"Classification   : {classification}")
    print(f"Trust Score      : {trust_result['trust_score']}")
    print(f"Assessment       : {trust_result['assessment']}")
    print(f"Justification    : {trust_result['justification']}")

        # Step 4: Create the verification record
    verdict = {
        "evidence_id": evidence_result["file_path"],
        "evidence_hash": evidence_result["evidence_hash"],
        "classification": classification,
        "confidence": confidence,
        "integrity_status": evidence_result["integrity_status"],
        "anomaly_findings": (
            ["Anomaly reported by operator"]
            if anomaly_detected else []
        ),
        "trust_score": trust_result["trust_score"]
    }

    # Step 5: Append the verdict to the audit chain
    record = record_case(verdict, evidence_bytes, b"{}", Path(file_path).name)

    print("\nAudit Record")
    print("------------")
    print(f"Timestamp     : {record['timestamp']}")
    print(f"Previous Hash : {record['previous_hash']}")
    print(f"Record Hash   : {record['record_hash']}")
    print(f"Case ID       : {record['case_id']}")
    print("Encrypted evidence stored; this CLI has no ML feature vector.")

    # Step 6: Verify the audit chain
    chain_result = verify_chain(path="audit_log.json")

    print("\nAudit Chain Verification")
    print("------------------------")
    print(f"Valid          : {chain_result['valid']}")
    print(f"Records Checked: {chain_result['records_checked']}")

    for error in chain_result["errors"]:
        print(f"Error: {error}")


if __name__ == "__main__":
    main()
