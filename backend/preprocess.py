
import pandas as pd
import glob
import os

# Dataset folder path
DATASET_PATH = "dataset"

# Find all CSV files
csv_files = glob.glob(os.path.join(DATASET_PATH, "*.csv"))

print("CSV Files Found:", len(csv_files))

# Read and combine datasets
dataframes = []

for file in csv_files:
    print("Reading:", os.path.basename(file))
    df = pd.read_csv(file, low_memory=False)
    dataframes.append(df)

data = pd.concat(dataframes, ignore_index=True)

# Clean column names
data.columns = data.columns.str.strip()

# Remove duplicate rows
data.drop_duplicates(inplace=True)

# Remove missing values
data.dropna(inplace=True)

# Save processed dataset
os.makedirs("dataset/processed", exist_ok=True)

data.to_csv("dataset/processed/network_data.csv", index=False)

print("\nDataset preprocessing completed!")
print("Final Dataset Shape:", data.shape)
print(data.head())
