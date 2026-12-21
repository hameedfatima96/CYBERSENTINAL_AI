import sys
from pathlib import Path

import numpy as np
import torch
import torch.nn.functional as F
import joblib

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.append(str(PROJECT_ROOT))

from src.detection.model import CyberSentinelModel
from src.response.alert_manager import AlertManager


# --------------------------------------------------
# Paths
# --------------------------------------------------

MODEL_PATH = (
    PROJECT_ROOT
    / "models"
    / "cicids2017_intrusion_detector.pth"
)

SCALER_PATH = (
    PROJECT_ROOT
    / "models"
    / "cicids2017_scaler.pkl"
)

FEATURE_PATH = (
    PROJECT_ROOT
    / "models"
    / "cicids2017_features.pkl"
)

TEST_DATA_PATH = (
    PROJECT_ROOT
    / "data"
    / "processed"
    / "X_test.npy"
)


# --------------------------------------------------
# Load model
# --------------------------------------------------

print("\n🛡️ CYBERSENTINEL-AI")
print("=" * 60)

print("\n📦 Loading trained intrusion detection model...")

checkpoint = torch.load(
    MODEL_PATH,
    map_location=torch.device("cpu")
)

model = CyberSentinelModel(
    input_size=checkpoint["input_size"],
    num_classes=checkpoint["num_classes"]
)

model.load_state_dict(
    checkpoint["model_state_dict"]
)

model.eval()

print("✅ Model loaded")


# --------------------------------------------------
# Load feature information
# --------------------------------------------------

feature_names = joblib.load(
    FEATURE_PATH
)

print(
    f"✅ Features loaded: {len(feature_names)}"
)


# --------------------------------------------------
# Load test sample
# --------------------------------------------------

print("\n📥 Loading CIC-IDS2017 test data...")

X_test = np.load(
    TEST_DATA_PATH
)

print(
    f"Test dataset shape: {X_test.shape}"
)


# --------------------------------------------------
# Select one sample
# --------------------------------------------------

sample_index = 0

network_event = X_test[
    sample_index
]

input_tensor = torch.tensor(
    network_event.reshape(1, -1),
    dtype=torch.float32
)


# --------------------------------------------------
# Prediction
# --------------------------------------------------

print("\n🧠 Analyzing network flow...")

with torch.no_grad():

    output = model(
        input_tensor
    )

    probabilities = F.softmax(
        output,
        dim=1
    )

    predicted_class = torch.argmax(
        probabilities,
        dim=1
    ).item()

    attack_probability = (
        probabilities[0, 1].item()
    )

    benign_probability = (
        probabilities[0, 0].item()
    )


# --------------------------------------------------
# Display result
# --------------------------------------------------

print("\n" + "=" * 60)

print("🔎 DETECTION RESULT")

print("=" * 60)

print(
    f"\nBENIGN probability: "
    f"{benign_probability * 100:.2f}%"
)

print(
    f"ATTACK probability: "
    f"{attack_probability * 100:.2f}%"
)


# --------------------------------------------------
# Alert handling
# --------------------------------------------------

if predicted_class == 1:

    print("\n🚨 POTENTIAL CYBER ATTACK DETECTED!")

    print(
        f"Threat confidence: "
        f"{attack_probability * 100:.2f}%"
    )

    alert_manager = AlertManager()

    alert_manager.create_alert(
        threat="CIC-IDS2017 Network Intrusion",
        confidence=attack_probability,
        source_ip="dataset-sample",
        protocol="Network Flow"
    )

else:

    print("\n🟢 BENIGN NETWORK ACTIVITY")

    print(
        f"Confidence: "
        f"{benign_probability * 100:.2f}%"
    )


print("\n" + "=" * 60)

print("✅ Detection pipeline completed.")

print("=" * 60)