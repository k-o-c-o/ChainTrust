def calculate_trust_score(
    integrity_status,
    confidence,
    anomaly_detected=False
):
    """
    Calculate a transparent Evidence Trust Score.

    Parameters:
        integrity_status: PASS, FAIL, or UNVERIFIED.
        confidence: ML model confidence from 0.0 to 1.0.
        anomaly_detected: Whether an anomaly was detected.

    Returns:
        Dictionary containing the score, assessment,
        and justification.
    """

    if not 0.0 <= confidence <= 1.0:
        raise ValueError("Confidence must be between 0.0 and 1.0.")

    integrity_status = integrity_status.upper()

    if integrity_status == "PASS":
        integrity_score = 1.0
    elif integrity_status == "UNVERIFIED":
        integrity_score = 0.5
    elif integrity_status == "FAIL":
        integrity_score = 0.0
    else:
        raise ValueError(
            "Integrity status must be PASS, FAIL, or UNVERIFIED."
        )

    anomaly_score = 0.0 if anomaly_detected else 1.0

    score = (
        0.4 * integrity_score
        + 0.4 * confidence
        + 0.2 * anomaly_score
    )

    trust_score = round(score * 100, 2)

    if trust_score >= 80:
        assessment = "HIGH TRUST"
    elif trust_score >= 50:
        assessment = "MEDIUM TRUST"
    else:
        assessment = "LOW TRUST"

    justification = (
        f"Integrity status: {integrity_status}. "
        f"ML confidence: {confidence:.2f}. "
        f"Anomaly detected: {anomaly_detected}."
    )

    return {
        "trust_score": trust_score,
        "assessment": assessment,
        "justification": justification
    }