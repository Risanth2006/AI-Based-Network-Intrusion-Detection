import os
import numpy as np
import pandas as pd
import joblib

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report,
    confusion_matrix
)

# ----------------------------------
# 1. Load Dataset
# ----------------------------------

print("=" * 55)
print("AI NETWORK INTRUSION DETECTION - MODEL TRAINING")
print("=" * 55)

DATA_PATH = "dataset/processed/network_data.csv"

data = pd.read_csv(DATA_PATH, nrows=100000)

print("\nDataset Loaded Successfully!")
print("Dataset Shape:", data.shape)

# ----------------------------------
# 2. Check Labels
# ----------------------------------

print("\nLabel Distribution:")
print(data["Label"].value_counts())

# ----------------------------------
# 3. Separate Features and Target
# ----------------------------------

X = data.drop("Label", axis=1)
y = data["Label"].map({
    "BENIGN": 0,
    "DDoS": 1
})

if y.isna().any():
    raise ValueError("Unknown labels found in dataset!")

# ----------------------------------
# 4. Data Cleaning
# ----------------------------------

X = X.apply(pd.to_numeric, errors="coerce")

X = X.replace([np.inf, -np.inf], np.nan)

X = X.clip(lower=-1e30, upper=1e30)

print("\nData Cleaning Completed!")

# ----------------------------------
# 5. Train Test Split
# ----------------------------------

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.2,
    random_state=42,
    stratify=y
)

print("\nTraining Records:", len(X_train))
print("Testing Records:", len(X_test))

# ----------------------------------
# 6. Create ML Pipeline
# ----------------------------------

model = Pipeline([
    (
        "imputer",
        SimpleImputer(strategy="median")
    ),
    (
        "classifier",
        RandomForestClassifier(
            n_estimators=100,
            random_state=42,
            n_jobs=-1,
            class_weight="balanced"
        )
    )
])

# ----------------------------------
# 7. Train Model
# ----------------------------------

print("\nTraining Random Forest Model...")

model.fit(X_train, y_train)

print("Model Training Completed!")

# ----------------------------------
# 8. Predictions
# ----------------------------------

y_pred = model.predict(X_test)

# ----------------------------------
# 9. Model Evaluation
# ----------------------------------

accuracy = accuracy_score(y_test, y_pred)

precision = precision_score(
    y_test, y_pred, zero_division=0
)

recall = recall_score(
    y_test, y_pred, zero_division=0
)

f1 = f1_score(
    y_test, y_pred, zero_division=0
)

print("\n" + "=" * 55)
print("MODEL PERFORMANCE RESULTS")
print("=" * 55)

print(f"Accuracy  : {accuracy * 100:.2f}%")
print(f"Precision : {precision * 100:.2f}%")
print(f"Recall    : {recall * 100:.2f}%")
print(f"F1-Score  : {f1 * 100:.2f}%")

# ----------------------------------
# 10. Classification Report
# ----------------------------------

print("\nClassification Report:")

print(
    classification_report(
        y_test,
        y_pred,
        target_names=["BENIGN", "DDoS"],
        zero_division=0
    )
)

# ----------------------------------
# 11. Confusion Matrix
# ----------------------------------

cm = confusion_matrix(y_test, y_pred)

print("\nConfusion Matrix:")
print(cm)

print("\nMatrix Format:")
print("TN:", cm[0][0])
print("FP:", cm[0][1])
print("FN:", cm[1][0])
print("TP:", cm[1][1])

# ----------------------------------
# 12. Save Model
# ----------------------------------

os.makedirs("backend", exist_ok=True)
os.makedirs("reports", exist_ok=True)

joblib.dump(
    model,
    "backend/intrusion_model.pkl"
)

joblib.dump(
    list(X.columns),
    "backend/feature_names.pkl"
)

print("\nModel Saved Successfully!")

# ----------------------------------
# 13. Save Evaluation Report
# ----------------------------------

evaluation = {
    "Accuracy": accuracy,
    "Precision": precision,
    "Recall": recall,
    "F1_Score": f1,
    "True_Negative": int(cm[0][0]),
    "False_Positive": int(cm[0][1]),
    "False_Negative": int(cm[1][0]),
    "True_Positive": int(cm[1][1])
}

pd.DataFrame([evaluation]).to_csv(
    "reports/model_evaluation.csv",
    index=False
)

print("Evaluation Report Saved!")

print("\nTRAINING AND EVALUATION COMPLETED!")
print("=" * 55)