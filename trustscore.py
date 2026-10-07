def calculate_trust_score(integrity_status, confidence, anomaly_detected=False):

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

    # Proposed integrity-aware (multiplicative) trust formula:
    # T = I * (0.4 + 0.4*C + 0.2*A)
    score = integrity_score * (0.4 + 0.4 * confidence + 0.2 * anomaly_score)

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
    
    
def calculate_trust_score_baseline(integrity_status, confidence, anomaly_detected=False):
    """Original additive formula, kept for comparison experiments."""
    integrity_status = integrity_status.upper()
    integrity_score = {"PASS": 1.0, "UNVERIFIED": 0.5, "FAIL": 0.0}.get(integrity_status)
    if integrity_score is None:
        raise ValueError("Integrity status must be PASS, FAIL, or UNVERIFIED.")

    anomaly_score = 0.0 if anomaly_detected else 1.0
    score = 0.4 * integrity_score + 0.4 * confidence + 0.2 * anomaly_score
    trust_score = round(score * 100, 2)

    if trust_score >= 80:
        assessment = "HIGH TRUST"
    elif trust_score >= 50:
        assessment = "MEDIUM TRUST"
    else:
        assessment = "LOW TRUST"

    return {"trust_score": trust_score, "assessment": assessment}


