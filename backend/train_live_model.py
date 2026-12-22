import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report
import joblib
import os

# Load processed network dataset
DATASET_PATH = "dataset/processed/network_data.csv"

print("Loading dataset...")

df = pd.read_csv(DATASET_PATH, nrows=100000)

# Select live-flow compatible features
features = [
    "Total Fwd Packets",
    "Total Length of Fwd Packets",
    "Flow Duration",
    "Packet Length Mean"
]

target = "Label"

# Check required columns
missing = [col for col in features + [target] if col not in df.columns]

if missing:
    raise ValueError(f"Missing columns: {missing}")

X = df[features].apply(pd.to_numeric, errors="coerce")
y = df[target].astype(str).str.strip()
print("Attack Types:", y.unique())

# Remove invalid rows
data = X.copy()
data["Label"] = y
data = data.replace([float("inf"), float("-inf")], float("nan"))
data = data.dropna()

X = data[features]
y = data["Label"]

# Train model
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)

model = RandomForestClassifier(
    n_estimators=100,
    random_state=42,
    class_weight="balanced",
    n_jobs=-1
)

print("Training model...")
model.fit(X_train, y_train)

predictions = model.predict(X_test)

print("Accuracy:", accuracy_score(y_test, predictions))
print("Feature Importance:")
for name, importance in zip(features, model.feature_importances_):
    print(name, round(importance, 4))
print(classification_report(y_test, predictions))

os.makedirs("backend", exist_ok=True)

joblib.dump(model, "backend/live_intrusion_model.pkl")
joblib.dump(features, "backend/live_feature_names.pkl")

print("Live model saved successfully!")

