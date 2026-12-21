import sys
from pathlib import Path

import numpy as np
import torch
import torch.nn.functional as F

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.append(str(PROJECT_ROOT))

from src.detection.model import CyberSentinelModel
from src.preprocessing.preprocess import CyberSentinelPreprocessor
from src.response.alert_manager import AlertManager


# --------------------------------------------------
# PATHS
# --------------------------------------------------

MODEL_PATH = PROJECT_ROOT / "models" / "intrusion_detector.pth"
SCALER_PATH = PROJECT_ROOT / "models" / "scaler.pkl"


# --------------------------------------------------
# LOAD MODEL
# --------------------------------------------------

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


# --------------------------------------------------
# LOAD PREPROCESSOR
# --------------------------------------------------

preprocessor = CyberSentinelPreprocessor()
preprocessor.load(SCALER_PATH)


# --------------------------------------------------
# CREATE DEMO NETWORK EVENT
# --------------------------------------------------

NUM_FEATURES = checkpoint["input_size"]

network_event = np.random.randn(
    NUM_FEATURES
)


# --------------------------------------------------
# PREPROCESS EVENT
# --------------------------------------------------

scaled_event = preprocessor.transform(
    network_event.reshape(1, -1)
)


input_tensor = torch.tensor(
    scaled_event,
    dtype=torch.float32
)


# --------------------------------------------------
# AI PREDICTION
# --------------------------------------------------

with torch.no_grad():

    output = model(input_tensor)

    probabilities = F.softmax(
        output,
        dim=1
    )

    predicted_class = torch.argmax(
        probabilities,
        dim=1
    ).item()

    confidence = probabilities[
        0,
        predicted_class
    ].item()


# --------------------------------------------------
# DISPLAY RESULT
# --------------------------------------------------

print("\n🛡️ CYBERSENTINEL-AI")
print("=" * 55)

if predicted_class == 0:

    print("\n🟢 NORMAL NETWORK ACTIVITY")
    print(f"Confidence: {confidence * 100:.2f}%")

    print("\nStatus:")
    print("System activity appears normal.")

else:

    print("\n🚨 POTENTIAL CYBER ATTACK DETECTED!")
    print(f"Threat Confidence: {confidence * 100:.2f}%")

    # --------------------------------------------------
    # SECURITY ALERT
    # --------------------------------------------------

    alert_manager = AlertManager()

    alert_manager.create_alert(
        threat="Network Intrusion",
        confidence=confidence,
        source_ip="192.168.x.x",
        protocol="TCP"
    )


print("\n" + "=" * 55)