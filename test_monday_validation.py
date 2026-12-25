import pandas as pd
import joblib
import numpy as np

print("=" * 60)
print("CROSS-CAPTURE BENIGN VALIDATION")
print("=" * 60)

# Load existing model
model = joblib.load("backend/intrusion_model.pkl")
features = joblib.load("backend/feature_names.pkl")

file_path = "dataset/Monday-WorkingHours.pcap_ISCX.csv"

total = 0
correct_benign = 0
false_positives = 0

print("\nProcessing Monday dataset...\n")

for chunk in pd.read_csv(
    file_path,
    chunksize=50000,
    low_memory=False
):

    chunk.columns = chunk.columns.str.strip()

    # Select BENIGN records only
    benign = chunk[
        chunk["Label"].astype(str).str.strip() == "BENIGN"
    ]

    if benign.empty:
        continue

    X = benign[features].copy()

    X = X.apply(pd.to_numeric, errors="coerce")
    X = X.replace([np.inf, -np.inf], np.nan)

    predictions = model.predict(X)

    total += len(predictions)
    correct_benign += int((predictions == 0).sum())
    false_positives += int((predictions == 1).sum())

    print("Processed:", total)

print("\n" + "=" * 60)
print("MONDAY VALIDATION RESULTS")
print("=" * 60)

print("Total BENIGN records:", total)
print("Correctly predicted BENIGN:", correct_benign)
print("Incorrectly predicted DDoS:", false_positives)

if total > 0:
    fpr = false_positives / total * 100
    print("False Positive Rate:", round(fpr, 4), "%")

print("\nValidation completed!")