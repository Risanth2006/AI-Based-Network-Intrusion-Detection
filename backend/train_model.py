
import numpy as np
import pandas as pd

# Load a small sample for initial testing
data = pd.read_csv(
    "dataset/processed/network_data.csv",
    nrows=100000
)

print("Dataset Loaded Successfully!")
print("Dataset Shape:", data.shape)

# Check target column
print("\nLabel Distribution:")
print(data["Label"].value_counts())

# Check missing values
print("\nMissing Values:")
print(data.isnull().sum().sum())

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report
import joblib

# Separate features and target
X = data.drop("Label", axis=1)
y = data["Label"]

# Convert labels into numbers
y = y.map({"BENIGN": 0, "DDoS": 1})

# Clean dataset
X = X.replace([np.inf, -np.inf], np.nan)
X = X.apply(pd.to_numeric, errors="coerce")
X = X.fillna(X.median())
X = X.clip(lower=-1e30, upper=1e30)

print("Data Cleaning Completed!")
print("Missing Values:", X.isnull().sum().sum())
print("Infinite Values:", np.isinf(X.to_numpy()).sum())

# Split dataset
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)

print("Training rows:", len(X_train))
print("Testing rows:", len(X_test))

# Train Random Forest Model

print("\nTraining Random Forest Model...")

model = RandomForestClassifier(
    n_estimators=100,
    random_state=42,
    n_jobs=-1,
    class_weight="balanced"
)

model.fit(X_train, y_train)

print("Model Training Completed!")

# Make Predictions

y_pred = model.predict(X_test)

# Calculate Accuracy

accuracy = accuracy_score(y_test, y_pred)

print("\nModel Accuracy:", accuracy * 100, "%")

print("\nClassification Report:")
print(classification_report(y_test, y_pred))

# Save trained model

joblib.dump(model, "backend/intrusion_model.pkl")

print("Model Saved Successfully!")

joblib.dump(list(X.columns), "backend/feature_names.pkl")
