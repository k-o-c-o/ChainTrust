from trustscore import calculate_trust_score


test_cases = [
    {
        "name": "High Trust Case",
        "integrity_status": "PASS",
        "confidence": 0.95,
        "anomaly_detected": False
    },
    {
        "name": "Medium Trust Case",
        "integrity_status": "PASS",
        "confidence": 0.60,
        "anomaly_detected": False
    },
    {
        "name": "Low Trust Case",
        "integrity_status": "FAIL",
        "confidence": 0.95,
        "anomaly_detected": True
    }
]


for case in test_cases:
    result = calculate_trust_score(
        integrity_status=case["integrity_status"],
        confidence=case["confidence"],
        anomaly_detected=case["anomaly_detected"]
    )

    print(f"\n{case['name']}")
    print("-" * len(case["name"]))
    print(f"Integrity Status : {case['integrity_status']}")
    print(f"ML Confidence   : {case['confidence']}")
    print(f"Anomaly Detected: {case['anomaly_detected']}")
    print(f"Trust Score     : {result['trust_score']}")
    print(f"Assessment      : {result['assessment']}")
    print(f"Justification   : {result['justification']}")