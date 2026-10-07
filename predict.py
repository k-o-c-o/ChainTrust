# predict.py
import joblib
import numpy as np
import pandas as pd

_model = joblib.load("models/random_forest.joblib")
_label_encoder = joblib.load("models/label_encoder.joblib")
_feature_cols = joblib.load("models/feature_cols.joblib")

def predict_verdict(feature_vector: dict) -> dict:
    row = pd.DataFrame([feature_vector])[_feature_cols]

    pred_idx = _model.predict(row)[0]
    proba = _model.predict_proba(row)[0]

    predicted_class = _label_encoder.inverse_transform([pred_idx])[0]
    confidence = float(np.max(proba))

    class_probabilities = {
        cls: float(p) for cls, p in zip(_label_encoder.classes_, proba)
    }

    anomaly_findings = []
    if confidence < 0.6:
        anomaly_findings.append("Low model confidence — verdict may be unreliable")

    return {
        "predicted_class": predicted_class,
        "confidence": confidence,
        "class_probabilities": class_probabilities,
        "anomaly_findings": anomaly_findings
    }
