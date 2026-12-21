import sys
import json
from pathlib import Path

import numpy as np
import torch
import torch.nn.functional as F
import joblib


PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.append(str(PROJECT_ROOT))


from src.llm.analyst import SecurityAnalyst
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

FEATURE_PATH = (
    PROJECT_ROOT
    / "models"
    / "cicids2017_features.pkl"
)

X_TEST_PATH = (
    PROJECT_ROOT
    / "data"
    / "processed"
    / "X_test.npy"
)

Y_TEST_PATH = (
    PROJECT_ROOT
    / "data"
    / "processed"
    / "y_test.npy"
)


# --------------------------------------------------
# Load model
# --------------------------------------------------

print("\n🛡️ CYBERSENTINEL-AI")
print("=" * 60)

checkpoint = torch.load(
    MODEL_PATH,
    map_location="cpu"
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
# Load test data
# --------------------------------------------------

X_test = np.load(X_TEST_PATH)
y_test = np.load(Y_TEST_PATH)

feature_names = joblib.load(
    FEATURE_PATH
)

print(
    f"✅ Test samples: "
    f"{len(X_test):,}"
)

print(
    f"✅ Features: "
    f"{len(feature_names)}"
)


# --------------------------------------------------
# Find a real attack sample
# --------------------------------------------------

attack_indices = np.where(
    y_test == 1
)[0]

if len(attack_indices) == 0:
    raise RuntimeError(
        "No attack samples found."
    )

sample_index = int(
    attack_indices[0]
)

network_event = X_test[
    sample_index
]

print(
    f"\n🔎 Testing attack sample: "
    f"#{sample_index}"
)


# --------------------------------------------------
# Prediction
# --------------------------------------------------

input_tensor = torch.tensor(
    network_event.reshape(1, -1),
    dtype=torch.float32
)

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

    benign_probability = (
        probabilities[0, 0].item()
    )

    attack_probability = (
        probabilities[0, 1].item()
    )


# --------------------------------------------------
# Display result
# --------------------------------------------------

print("\n" + "=" * 60)
print("🔎 ATTACK DETECTION TEST")
print("=" * 60)

print(
    "\nActual dataset label: ATTACK"
)

print(
    f"BENIGN probability: "
    f"{benign_probability * 100:.4f}%"
)

print(
    f"ATTACK probability: "
    f"{attack_probability * 100:.4f}%"
)


# --------------------------------------------------
# Attack detected
# --------------------------------------------------

if predicted_class == 1:

    print(
        "\n🚨 ATTACK SUCCESSFULLY DETECTED!"
    )

    # --------------------------------------------------
    # Create security incident
    # --------------------------------------------------

    alert_manager = AlertManager()

    incident = alert_manager.create_alert(
        threat="CIC-IDS2017 Network Attack",
        confidence=attack_probability,
        source_ip="dataset-sample",
        protocol="Network Flow"
    )

    # --------------------------------------------------
    # AI Security Analyst
    # --------------------------------------------------

    print(
        "\n🤖 Sending incident "
        "to AI Security Analyst..."
    )

    analyst = SecurityAnalyst()

    analysis = analyst.analyze_incident(
        incident
    )

    # --------------------------------------------------
    # Save AI Security Analysis
    # --------------------------------------------------

    incident[
        "ai_security_analysis"
    ] = analysis

    AI_REPORT_PATH = (
        PROJECT_ROOT
        / "logs"
        / "ai_security_reports.jsonl"
    )

    with open(
        AI_REPORT_PATH,
        "a",
        encoding="utf-8"
    ) as file:

        file.write(
            json.dumps(
                incident
            )
            + "\n"
        )

    # --------------------------------------------------
    # Display AI report
    # --------------------------------------------------

    print("\n" + "=" * 60)
    print(
        "🤖 AI SECURITY ANALYST REPORT"
    )
    print("=" * 60)

    print(
        "\n" + analysis
    )

    print(
        "\n💾 AI security analysis saved to:"
    )

    print(
        AI_REPORT_PATH
    )

    print("\n" + "=" * 60)


# --------------------------------------------------
# Attack not detected
# --------------------------------------------------

else:

    print(
        "\n⚠️ ATTACK WAS NOT DETECTED"
    )

    print(
        "This sample represents "
        "a false negative."
    )


# --------------------------------------------------
# Finished
# --------------------------------------------------

print("\n" + "=" * 60)
print(
    "✅ Attack detection test completed."
)
print("=" * 60)