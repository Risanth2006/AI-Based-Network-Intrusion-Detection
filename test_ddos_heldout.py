import pandas as pd
import joblib
import numpy as np

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report
)

print("=" * 60)
print("HELD-OUT DDoS DETECTION TEST")
print("=" * 60)

# Load trained model and features
model = joblib.load("backend/intrusion_model.pkl")
features = joblib.load("backend/feature_names.pkl")

file_path = "dataset/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"

# Skip first 100000 training rows
total = 0
y_true_all = []
y_pred_all = []

print("\nProcessing remaining dataset records...")

for chunk in pd.read_csv(
    file_path,
    skiprows=range(1, 100001),
    chunksize=25000,
    low_memory=False
):

    chunk.columns = chunk.columns.str.strip()

    # Keep only BENIGN and DDoS
    chunk["Label"] = chunk["Label"].astype(str).str.strip()
    chunk = chunk[chunk["Label"].isin(["BENIGN", "DDoS"])]

    if chunk.empty:
        continue

    y_true = chunk["Label"].map({
        "BENIGN": 0,
        "DDoS": 1
    })

    X = chunk[features].copy()
    X = X.apply(pd.to_numeric, errors="coerce")
    X = X.replace([np.inf, -np.inf], np.nan)

    predictions = model.predict(X)

    y_true_all.extend(y_true.tolist())
    y_pred_all.extend(predictions.tolist())

    total += len(chunk)

    print("Processed:", total)

# Calculate metrics
print("\n" + "=" * 60)
print("HELD-OUT TEST RESULTS")
print("=" * 60)

print("Total records:", total)

print("Accuracy:",
      round(accuracy_score(y_true_all, y_pred_all) * 100, 4), "%")

print("Precision:",
      round(precision_score(y_true_all, y_pred_all) * 100, 4), "%")

print("Recall:",
      round(recall_score(y_true_all, y_pred_all) * 100, 4), "%")

print("F1 Score:",
      round(f1_score(y_true_all, y_pred_all) * 100, 4), "%")

print("\nConfusion Matrix:")
print(confusion_matrix(y_true_all, y_pred_all))

print("\nClassification Report:")
print(classification_report(
    y_true_all,
    y_pred_all,
    target_names=["BENIGN", "DDoS"]
))

print("\nTesting completed successfully!")