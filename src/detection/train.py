import sys
from pathlib import Path

import numpy as np
import torch
import torch.nn as nn
import torch.optim as optim

from sklearn.datasets import make_classification
from sklearn.model_selection import train_test_split

from sklearn.metrics import classification_report

# Add project root to Python path
PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.append(str(PROJECT_ROOT))

from src.detection.model import CyberSentinelModel
from src.preprocessing.preprocess import CyberSentinelPreprocessor

# -----------------------------
# 1. CONFIGURATION
# -----------------------------

RANDOM_STATE = 42
NUM_SAMPLES = 5000
NUM_FEATURES = 20
NUM_CLASSES = 2
EPOCHS = 30
BATCH_SIZE = 64
LEARNING_RATE = 0.001


# -----------------------------
# 2. CREATE DEMO DATASET
# -----------------------------

print("\n🛡️ CyberSentinel-AI")
print("=" * 50)
print("Creating cybersecurity demo dataset...")

X, y = make_classification(
    n_samples=NUM_SAMPLES,
    n_features=NUM_FEATURES,
    n_informative=15,
    n_redundant=3,
    n_classes=NUM_CLASSES,
    weights=[0.7, 0.3],
    random_state=RANDOM_STATE
)

print(f"Dataset shape: {X.shape}")
print(f"Normal samples: {(y == 0).sum()}")
print(f"Attack samples: {(y == 1).sum()}")


# -----------------------------
# 3. SPLIT DATA
# -----------------------------

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.2,
    random_state=RANDOM_STATE,
    stratify=y
)


# -----------------------------
# 4. NORMALIZE DATA
# -----------------------------

preprocessor = CyberSentinelPreprocessor()

X_train = preprocessor.fit_transform(X_train)
X_test = preprocessor.transform(X_test)


# -----------------------------
# 5. CONVERT TO PYTORCH
# -----------------------------

X_train_tensor = torch.tensor(
    X_train,
    dtype=torch.float32
)

X_test_tensor = torch.tensor(
    X_test,
    dtype=torch.float32
)

y_train_tensor = torch.tensor(
    y_train,
    dtype=torch.long
)

y_test_tensor = torch.tensor(
    y_test,
    dtype=torch.long
)


# -----------------------------
# 6. CREATE MODEL
# -----------------------------

model = CyberSentinelModel(
    input_size=NUM_FEATURES,
    num_classes=NUM_CLASSES
)

criterion = nn.CrossEntropyLoss()

optimizer = optim.Adam(
    model.parameters(),
    lr=LEARNING_RATE
)


# -----------------------------
# 7. TRAIN MODEL
# -----------------------------

print("\n🧠 Training Deep Learning Model...\n")

for epoch in range(EPOCHS):

    model.train()

    optimizer.zero_grad()

    outputs = model(X_train_tensor)

    loss = criterion(
        outputs,
        y_train_tensor
    )

    loss.backward()

    optimizer.step()

    if (epoch + 1) % 5 == 0:

        print(
            f"Epoch [{epoch + 1}/{EPOCHS}] "
            f"Loss: {loss.item():.4f}"
        )


# -----------------------------
# 8. EVALUATE MODEL
# -----------------------------

model.eval()

with torch.no_grad():

    outputs = model(X_test_tensor)

    _, predictions = torch.max(
        outputs,
        1
    )


print("\n📊 Classification Report\n")

print(
    classification_report(
        y_test,
        predictions.numpy(),
        target_names=[
            "Normal",
            "Attack"
        ]
    )
)

# -----------------------------
# SAVE PREPROCESSOR
# -----------------------------

SCALER_PATH = PROJECT_ROOT / "models" / "scaler.pkl"

preprocessor.save(SCALER_PATH)

print(f"\n✅ Preprocessor saved!")
print(f"📁 Location: {SCALER_PATH}")

# -----------------------------
# 9. SAVE MODEL
# -----------------------------

MODEL_PATH = PROJECT_ROOT / "models" / "intrusion_detector.pth"

torch.save(
    {
        "model_state_dict": model.state_dict(),
        "input_size": NUM_FEATURES,
        "num_classes": NUM_CLASSES
    },
    MODEL_PATH
)

print("\n✅ Model saved successfully!")
print(f"📁 Location: {MODEL_PATH}")