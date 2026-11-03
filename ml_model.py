# ml_model.py
import pandas as pd
import joblib
import os
from sklearn.preprocessing import LabelEncoder
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.ensemble import IsolationForest

def main():
    df = pd.read_parquet("Obfuscated-MalMem2022.parquet")

    df['CoarseLabel'] = df['Category'].apply(
        lambda x: 'Benign' if x == 'Benign' else x.split('-')[0]
    )

    feature_cols = [c for c in df.columns if c not in ['Category', 'Class', 'CoarseLabel']]
    X = df[feature_cols]
    y = df['CoarseLabel']

    le = LabelEncoder()
    y_encoded = le.fit_transform(y)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y_encoded, test_size=0.2, random_state=42, stratify=y_encoded
    )

    clf = RandomForestClassifier(
        n_estimators=300,
        class_weight='balanced',
        random_state=42,
        n_jobs=-1
    )
    clf.fit(X_train, y_train)
    
    iso = IsolationForest(
        n_estimators=200,
        contamination=0.02,
        random_state=42,
        n_jobs=-1
    )
    
    iso.fit(X_train)

    test_flags = iso.predict(X_test) == -1
    print(f"Isolation Forest flag rate on test set: {test_flags.mean():.3%}")
    for cls_idx, cls_name in enumerate(le.classes_):
        mask = (y_test == cls_idx)
        print(f"  {cls_name:<11} flagged: {test_flags[mask].mean():.3%}")

    # sanity check: inputs far outside the training distribution
    ood_flags = iso.predict(X_test * 5) == -1
    print(f"Flag rate on 5x-scaled inputs: {ood_flags.mean():.3%}")

    preds = clf.predict(X_test)
    print(classification_report(y_test, preds, target_names=le.classes_))
    print(confusion_matrix(y_test, preds))

    os.makedirs("models", exist_ok=True)
    joblib.dump(clf, "models/random_forest.joblib")
    joblib.dump(le, "models/label_encoder.joblib")
    joblib.dump(feature_cols, "models/feature_cols.joblib")
    joblib.dump(iso, "models/isolation_forest.joblib")

if __name__ == "__main__":
    main()
