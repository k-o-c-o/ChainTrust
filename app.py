from evidence import verify_evidence
from trustscore import calculate_trust_score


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
    evidence_result = verify_evidence(
        file_path,
        reference_hash
    )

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


if __name__ == "__main__":
    main()