import pandas as pd
import joblib
import numpy as np
from sklearn.metrics import confusion_matrix, classification_report

print("=" * 55)
print("INDEPENDENT BENIGN FALSE-POSITIVE TEST")
print("=" * 55)

# Load existing model and feature names
model = joblib.load("backend/intrusion_model.pkl")
features = joblib.load("backend/feature_names.pkl")

# Load Wednesday dataset
file_path = "dataset/Wednesday-workingHours.pcap_ISCX.csv"

data = pd.read_csv(file_path, low_memory=False)
data.columns = data.columns.str.strip()

# Select BENIGN records only
data = data[data["Label"].astype(str).str.strip() == "BENIGN"].copy()

print("\nBENIGN records available:", len(data))

# Select the model's 78 features
X = data[features].copy()

# Convert features to numeric
X = X.apply(pd.to_numeric, errors="coerce")
X = X.replace([np.inf, -np.inf], np.nan)

# Predict
predictions = model.predict(X)

# Model classes: 0 = BENIGN, 1 = DDoS
false_positives = int((predictions == 1).sum())
correct_benign = int((predictions == 0).sum())

print("\nIndependent Test Results")
print("Total BENIGN records tested:", len(predictions))
print("Correctly predicted BENIGN:", correct_benign)
print("Incorrectly predicted DDoS:", false_positives)

if len(predictions) > 0:
    print("False Positive Rate:",
          round(false_positives / len(predictions) * 100, 4), "%")

print("\nTesting completed.")