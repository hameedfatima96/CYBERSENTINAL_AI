import sys
from pathlib import Path

import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
import joblib


# ============================================================
# PATHS
# ============================================================

PROJECT_ROOT = Path(__file__).resolve().parents[2]

DATA_DIR = (
    PROJECT_ROOT
    / "data"
    / "cicids2017"
    / "MachineLearningCSV"
    / "MachineLearningCVE"
)

OUTPUT_DIR = PROJECT_ROOT / "data" / "processed"
MODEL_DIR = PROJECT_ROOT / "models"

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
MODEL_DIR.mkdir(parents=True, exist_ok=True)


# ============================================================
# SETTINGS
# ============================================================

RANDOM_STATE = 42
TEST_SIZE = 0.20


# ============================================================
# FIND CSV FILES
# ============================================================

csv_files = list(DATA_DIR.glob("*.csv"))

print("\n🛡️ CyberSentinel-AI")
print("=" * 60)

print(f"\nDataset directory:")
print(DATA_DIR)

print(f"\nCSV files found: {len(csv_files)}")

for file in csv_files:
    print(f"  • {file.name}")


if not csv_files:
    raise FileNotFoundError(
        "No CIC-IDS2017 CSV files were found."
    )


# ============================================================
# LOAD DATA
# ============================================================

dataframes = []

print("\n📥 Loading CIC-IDS2017 files...\n")

for file in csv_files:

    print(f"Loading: {file.name}")

    df = pd.read_csv(
        file,
        low_memory=False
    )

    # Remove spaces from column names
    df.columns = df.columns.str.strip()

    dataframes.append(df)


# ============================================================
# COMBINE DATA
# ============================================================

print("\n🔗 Combining datasets...")

data = pd.concat(
    dataframes,
    ignore_index=True
)

print(f"Combined shape: {data.shape}")


# ============================================================
# CLEAN LABELS
# ============================================================

data["Label"] = (
    data["Label"]
    .astype(str)
    .str.strip()
)


print("\n🏷️ Original labels:")

print(
    data["Label"]
    .value_counts()
)


# ============================================================
# CONVERT LABEL
# ============================================================

# Binary classification:
# 0 = BENIGN
# 1 = ATTACK

data["target"] = (
    data["Label"]
    .apply(
        lambda x: 0
        if x.upper() == "BENIGN"
        else 1
    )
)


# Remove original text label

data = data.drop(
    columns=["Label"]
)


# ============================================================
# HANDLE INFINITE VALUES
# ============================================================

data = data.replace(
    [np.inf, -np.inf],
    np.nan
)


# ============================================================
# CONVERT FEATURES TO NUMERIC
# ============================================================

feature_columns = [
    column
    for column in data.columns
    if column != "target"
]

for column in feature_columns:

    data[column] = pd.to_numeric(
        data[column],
        errors="coerce"
    )


# ============================================================
# REMOVE MISSING VALUES
# ============================================================

before = len(data)

data = data.dropna()

after = len(data)

print(
    f"\n🧹 Removed {before - after:,} invalid rows."
)

print(
    f"Remaining rows: {after:,}"
)


# ============================================================
# REMOVE DUPLICATES
# ============================================================

before = len(data)

data = data.drop_duplicates()

after = len(data)

print(
    f"Removed {before - after:,} duplicate rows."
)

print(
    f"Final rows: {after:,}"
)


# ============================================================
# FEATURES / TARGET
# ============================================================

X = data.drop(
    columns=["target"]
)

y = data["target"]


print("\n📊 Final dataset:")
print(f"Features: {X.shape[1]}")
print(f"Samples:  {X.shape[0]}")

print("\nClass distribution:")

print(
    y.value_counts()
    .rename(
        index={
            0: "BENIGN",
            1: "ATTACK"
        }
    )
)


# ============================================================
# TRAIN / TEST SPLIT
# ============================================================

X_train, X_test, y_train, y_test = train_test_split(

    X,
    y,

    test_size=TEST_SIZE,

    random_state=RANDOM_STATE,

    stratify=y
)


# ============================================================
# FEATURE SCALING
# ============================================================

print("\n⚙️ Scaling features...")

scaler = StandardScaler()

X_train_scaled = scaler.fit_transform(
    X_train
)

X_test_scaled = scaler.transform(
    X_test
)


# ============================================================
# SAVE SCALER
# ============================================================

scaler_path = (
    MODEL_DIR
    / "cicids2017_scaler.pkl"
)

joblib.dump(
    scaler,
    scaler_path
)


# ============================================================
# SAVE FEATURE NAMES
# ============================================================

feature_path = (
    MODEL_DIR
    / "cicids2017_features.pkl"
)

joblib.dump(
    list(X.columns),
    feature_path
)


# ============================================================
# SAVE PROCESSED DATA
# ============================================================

np.save(
    OUTPUT_DIR / "X_train.npy",
    X_train_scaled
)

np.save(
    OUTPUT_DIR / "X_test.npy",
    X_test_scaled
)

np.save(
    OUTPUT_DIR / "y_train.npy",
    y_train.to_numpy()
)

np.save(
    OUTPUT_DIR / "y_test.npy",
    y_test.to_numpy()
)


# ============================================================
# SUMMARY
# ============================================================

print("\n" + "=" * 60)

print("✅ CIC-IDS2017 preprocessing completed!")

print("\nTraining samples:")
print(X_train_scaled.shape)

print("\nTesting samples:")
print(X_test_scaled.shape)

print("\nNumber of features:")
print(X_train_scaled.shape[1])

print("\nSaved files:")

print(f"📁 {OUTPUT_DIR / 'X_train.npy'}")
print(f"📁 {OUTPUT_DIR / 'X_test.npy'}")
print(f"📁 {OUTPUT_DIR / 'y_train.npy'}")
print(f"📁 {OUTPUT_DIR / 'y_test.npy'}")

print(f"\n📁 {scaler_path}")
print(f"📁 {feature_path}")

print("=" * 60)