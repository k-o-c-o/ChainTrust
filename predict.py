# predict.py
import joblib
import numpy as np
import pandas as pd

_model = joblib.load("models/random_forest.joblib")
_label_encoder = joblib.load("models/label_encoder.joblib")
_feature_cols = joblib.load("models/feature_cols.joblib")
_iso = joblib.load("models/isolation_forest.joblib")

def predict_verdict(feature_vector: dict) -> dict:
    row = pd.DataFrame([feature_vector])[_feature_cols]

    pred_idx = _model.predict(row)[0]
    proba = _model.predict_proba(row)[0]

    predicted_class = _label_encoder.inverse_transform([pred_idx])[0]
    confidence = float(np.max(proba))

    class_probabilities = {
        cls: float(p) for cls, p in zip(_label_encoder.classes_, proba)
    }

    iso_score = float(_iso.decision_function(row)[0])  # negative = anomalous
    iso_flag = bool(_iso.predict(row)[0] == -1)

    anomaly_findings = []
    if iso_flag:
        anomaly_findings.append(
            "Isolation Forest: input lies outside the training distribution"
        )
    if confidence < 0.6:
        anomaly_findings.append(
            "Low model confidence: type prediction may be unreliable"
        )

    return {
        "predicted_class": predicted_class,
        "confidence": confidence,
        "class_probabilities": class_probabilities,
        "anomaly_detected": iso_flag,
        "anomaly_score": iso_score,
        "anomaly_findings": anomaly_findings
    }
    
