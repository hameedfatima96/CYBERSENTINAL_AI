import sys
from pathlib import Path

import numpy as np
import torch
import torch.nn as nn
import torch.optim as optim

from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    roc_auc_score
)

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.append(str(PROJECT_ROOT))

from src.detection.model import CyberSentinelModel


# ============================================================
# CONFIGURATION
# ============================================================

TRAIN_EPOCHS = 10
BATCH_SIZE = 2048
LEARNING_RATE = 0.001

DATA_DIR = PROJECT_ROOT / "data" / "processed"
MODEL_DIR = PROJECT_ROOT / "models"

MODEL_DIR.mkdir(
    parents=True,
    exist_ok=True
)


# ============================================================
# DEVICE
# ============================================================

device = torch.device("cpu")

print("\n🛡️ CYBERSENTINEL-AI")
print("=" * 60)

print(f"\nDevice: {device}")


# ============================================================
# LOAD DATA
# ============================================================

print("\n📥 Loading CIC-IDS2017 processed data...")

X_train = np.load(
    DATA_DIR / "X_train.npy"
)

X_test = np.load(
    DATA_DIR / "X_test.npy"
)

y_train = np.load(
    DATA_DIR / "y_train.npy"
)

y_test = np.load(
    DATA_DIR / "y_test.npy"
)

print(f"Training data: {X_train.shape}")
print(f"Testing data:  {X_test.shape}")


# ============================================================
# CONVERT TO TENSORS
# ============================================================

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


# ============================================================
# CREATE MODEL
# ============================================================

model = CyberSentinelModel(
    input_size=X_train.shape[1],
    num_classes=2
)

model.to(device)


# ============================================================
# LOSS FUNCTION
# ============================================================

criterion = nn.CrossEntropyLoss()


# ============================================================
# OPTIMIZER
# ============================================================

optimizer = optim.Adam(
    model.parameters(),
    lr=LEARNING_RATE
)


# ============================================================
# TRAINING
# ============================================================

print("\n🧠 Training deep-learning intrusion detector...\n")

num_samples = len(X_train_tensor)

for epoch in range(TRAIN_EPOCHS):

    model.train()

    permutation = torch.randperm(
        num_samples
    )

    epoch_loss = 0.0

    for i in range(
        0,
        num_samples,
        BATCH_SIZE
    ):

        indices = permutation[
            i:i + BATCH_SIZE
        ]

        batch_x = X_train_tensor[
            indices
        ].to(device)

        batch_y = y_train_tensor[
            indices
        ].to(device)

        optimizer.zero_grad()

        outputs = model(batch_x)

        loss = criterion(
            outputs,
            batch_y
        )

        loss.backward()

        optimizer.step()

        epoch_loss += (
            loss.item()
            * len(batch_x)
        )

    average_loss = (
        epoch_loss
        / num_samples
    )

    print(
        f"Epoch [{epoch + 1}/{TRAIN_EPOCHS}] "
        f"Loss: {average_loss:.4f}"
    )


# ============================================================
# EVALUATION
# ============================================================

print("\n📊 Evaluating model...")

model.eval()

all_predictions = []
all_probabilities = []

with torch.no_grad():

    for i in range(
        0,
        len(X_test_tensor),
        BATCH_SIZE
    ):

        batch_x = X_test_tensor[
            i:i + BATCH_SIZE
        ].to(device)

        outputs = model(
            batch_x
        )

        probabilities = torch.softmax(
            outputs,
            dim=1
        )

        predictions = torch.argmax(
            probabilities,
            dim=1
        )

        all_predictions.extend(
            predictions.cpu().numpy()
        )

        all_probabilities.extend(
            probabilities[:, 1]
            .cpu()
            .numpy()
        )


predictions = np.array(
    all_predictions
)

attack_probabilities = np.array(
    all_probabilities
)


# ============================================================
# CLASSIFICATION REPORT
# ============================================================

print("\n📋 Classification Report\n")

print(
    classification_report(
        y_test,
        predictions,
        target_names=[
            "BENIGN",
            "ATTACK"
        ],
        digits=4
    )
)


# ============================================================
# CONFUSION MATRIX
# ============================================================

print("\n🔎 Confusion Matrix\n")

cm = confusion_matrix(
    y_test,
    predictions
)

print(cm)


# ============================================================
# ROC-AUC
# ============================================================

roc_auc = roc_auc_score(
    y_test,
    attack_probabilities
)

print(
    f"\n🎯 ROC-AUC: {roc_auc:.4f}"
)


# ============================================================
# SAVE MODEL
# ============================================================

MODEL_PATH = (
    MODEL_DIR
    / "cicids2017_intrusion_detector.pth"
)

torch.save(
    {
        "model_state_dict":
            model.state_dict(),

        "input_size":
            X_train.shape[1],

        "num_classes":
            2
    },
    MODEL_PATH
)


print("\n✅ CIC-IDS2017 model saved!")

print(
    f"📁 {MODEL_PATH}"
)

print("\n" + "=" * 60)