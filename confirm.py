import pandas as pd
import json

df = pd.read_parquet("Obfuscated-MalMem2022.parquet")
df['CoarseLabel'] = df['Category'].apply(lambda x: 'Benign' if x == 'Benign' else x.split('-')[0])
feature_cols = [c for c in df.columns if c not in ['Category', 'Class', 'CoarseLabel']]

for label in df['CoarseLabel'].unique():
    row = df[df['CoarseLabel'] == label].iloc[0]
    sample = row[feature_cols].to_dict()
    with open(f"sample_{label.lower()}.json", "w") as f:
        json.dump(sample, f, indent=2)
    print(f"Saved sample_{label.lower()}.json")
