import os
import sys
import joblib
import numpy as np
import pandas as pd
import torch

# ---------------------------------------------------------
# Project paths
# ---------------------------------------------------------
PROJECT_ROOT = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..")
)

MODEL_PATH = os.path.join(
    PROJECT_ROOT,
    "models",
    "cicids2017_intrusion_detector.pth"
)

SCALER_PATH = os.path.join(
    PROJECT_ROOT,
    "models",
    "cicids2017_scaler.pkl"
)

FEATURES_PATH = os.path.join(
    PROJECT_ROOT,
    "models",
    "cicids2017_features.pkl"
)

# CICFlowMeter live CSV
DEFAULT_CSV = (
    r"C:\Users\mzaid\OneDrive\Desktop\CICFlowMeter"
    r"\data\daily\2026-09-13_Flow.csv"
)


# ---------------------------------------------------------
# Import model
# ---------------------------------------------------------
sys.path.insert(0, PROJECT_ROOT)

from src.detection.model import CyberSentinelModel
from src.response.alert_manager import AlertManager

# ---------------------------------------------------------
# Load model, scaler and feature list
# ---------------------------------------------------------
print("\n" + "=" * 70)
print(" CYBERSENTINEL-AI — LIVE CICFLOWMETER INFERENCE")
print("=" * 70)

print("\n[1/5] Loading model...")

scaler = joblib.load(SCALER_PATH)

feature_names = joblib.load(
    FEATURES_PATH
)

model = CyberSentinelModel(
    input_size=len(feature_names),
    num_classes=2
)

checkpoint = torch.load(
    MODEL_PATH,
    map_location="cpu",
    weights_only=False
)

if (
    isinstance(checkpoint, dict)
    and "model_state_dict" in checkpoint
):
    model.load_state_dict(
        checkpoint["model_state_dict"]
    )
else:
    model.load_state_dict(
        checkpoint
    )

model.eval()

alert_manager = AlertManager()
print(
    f"      Model features : "
    f"{len(feature_names)}"
)

print(
    f"      Scaler features: "
    f"{scaler.n_features_in_}"
)

print(
    "      Model loaded successfully."
)


# ---------------------------------------------------------
# CICFlowMeter → CIC-IDS2017 feature mapping
# ---------------------------------------------------------
COLUMN_MAP = {

    "Destination Port":
        "Dst Port",

    "Flow Duration":
        "Flow Duration",

    "Total Fwd Packets":
        "Total Fwd Packet",

    "Total Backward Packets":
        "Total Bwd packets",

    "Total Length of Fwd Packets":
        "Total Length of Fwd Packet",

    "Total Length of Bwd Packets":
        "Total Length of Bwd Packet",

    "Fwd Packet Length Max":
        "Fwd Packet Length Max",

    "Fwd Packet Length Min":
        "Fwd Packet Length Min",

    "Fwd Packet Length Mean":
        "Fwd Packet Length Mean",

    "Fwd Packet Length Std":
        "Fwd Packet Length Std",

    "Bwd Packet Length Max":
        "Bwd Packet Length Max",

    "Bwd Packet Length Min":
        "Bwd Packet Length Min",

    "Bwd Packet Length Mean":
        "Bwd Packet Length Mean",

    "Bwd Packet Length Std":
        "Bwd Packet Length Std",

    "Flow Bytes/s":
        "Flow Bytes/s",

    "Flow Packets/s":
        "Flow Packets/s",

    "Flow IAT Mean":
        "Flow IAT Mean",

    "Flow IAT Std":
        "Flow IAT Std",

    "Flow IAT Max":
        "Flow IAT Max",

    "Flow IAT Min":
        "Flow IAT Min",

    "Fwd IAT Total":
        "Fwd IAT Total",

    "Fwd IAT Mean":
        "Fwd IAT Mean",

    "Fwd IAT Std":
        "Fwd IAT Std",

    "Fwd IAT Max":
        "Fwd IAT Max",

    "Fwd IAT Min":
        "Fwd IAT Min",

    "Bwd IAT Total":
        "Bwd IAT Total",

    "Bwd IAT Mean":
        "Bwd IAT Mean",

    "Bwd IAT Std":
        "Bwd IAT Std",

    "Bwd IAT Max":
        "Bwd IAT Max",

    "Bwd IAT Min":
        "Bwd IAT Min",

    "Fwd PSH Flags":
        "Fwd PSH Flags",

    "Bwd PSH Flags":
        "Bwd PSH Flags",

    "Fwd URG Flags":
        "Fwd URG Flags",

    "Bwd URG Flags":
        "Bwd URG Flags",

    "Fwd Header Length":
        "Fwd Header Length",

    "Bwd Header Length":
        "Bwd Header Length",

    "Fwd Packets/s":
        "Fwd Packets/s",

    "Bwd Packets/s":
        "Bwd Packets/s",

    "Min Packet Length":
        "Packet Length Min",

    "Max Packet Length":
        "Packet Length Max",

    "Packet Length Mean":
        "Packet Length Mean",

    "Packet Length Std":
        "Packet Length Std",

    "Packet Length Variance":
        "Packet Length Variance",

    "FIN Flag Count":
        "FIN Flag Count",

    "SYN Flag Count":
        "SYN Flag Count",

    "RST Flag Count":
        "RST Flag Count",

    "PSH Flag Count":
        "PSH Flag Count",

    "ACK Flag Count":
        "ACK Flag Count",

    "URG Flag Count":
        "URG Flag Count",

    # CIC-IDS2017 training data calls this CWE.
    # CICFlowMeter exposes the corresponding CWR flag.
    "CWE Flag Count":
        "CWR Flag Count",

    "ECE Flag Count":
        "ECE Flag Count",

    "Down/Up Ratio":
        "Down/Up Ratio",

    "Average Packet Size":
        "Average Packet Size",

    "Avg Fwd Segment Size":
        "Fwd Segment Size Avg",

    "Avg Bwd Segment Size":
        "Bwd Segment Size Avg",

    # Duplicated feature in CIC-IDS2017.
    "Fwd Header Length.1":
        "Fwd Header Length",

    "Fwd Avg Bytes/Bulk":
        "Fwd Bytes/Bulk Avg",

    "Fwd Avg Packets/Bulk":
        "Fwd Packet/Bulk Avg",

    "Fwd Avg Bulk Rate":
        "Fwd Bulk Rate Avg",

    "Bwd Avg Bytes/Bulk":
        "Bwd Bytes/Bulk Avg",

    "Bwd Avg Packets/Bulk":
        "Bwd Packet/Bulk Avg",

    "Bwd Avg Bulk Rate":
        "Bwd Bulk Rate Avg",

    "Subflow Fwd Packets":
        "Subflow Fwd Packets",

    "Subflow Fwd Bytes":
        "Subflow Fwd Bytes",

    "Subflow Bwd Packets":
        "Subflow Bwd Packets",

    "Subflow Bwd Bytes":
        "Subflow Bwd Bytes",

    "Init_Win_bytes_forward":
        "FWD Init Win Bytes",

    "Init_Win_bytes_backward":
        "Bwd Init Win Bytes",

    "act_data_pkt_fwd":
        "Fwd Act Data Pkts",

    "min_seg_size_forward":
        "Fwd Seg Size Min",

    "Active Mean":
        "Active Mean",

    "Active Std":
        "Active Std",

    "Active Max":
        "Active Max",

    "Active Min":
        "Active Min",

    "Idle Mean":
        "Idle Mean",

    "Idle Std":
        "Idle Std",

    "Idle Max":
        "Idle Max",

    "Idle Min":
        "Idle Min",
}


# ---------------------------------------------------------
# Build exact 78-feature vector
# ---------------------------------------------------------
def build_features(row):

    values = []

    for feature in feature_names:

        if feature not in COLUMN_MAP:

            raise KeyError(
                f"No CICFlowMeter mapping exists "
                f"for model feature: {feature}"
            )

        source_column = COLUMN_MAP[feature]

        if source_column not in row.index:

            raise KeyError(
                f"Live CSV is missing required column: "
                f"{source_column}"
            )

        value = row[source_column]

        try:

            value = float(value)

        except (
            ValueError,
            TypeError
        ):

            value = np.nan

        values.append(value)

    return np.array(
        values,
        dtype=np.float64
    )


# ---------------------------------------------------------
# Predict one flow
# ---------------------------------------------------------
def predict_flow(row):

    features = build_features(row)

    # CICFlowMeter can produce NaN/Inf
    # for some short flows.
    features = np.where(
        np.isfinite(features),
        features,
        0.0
    )

    # Reshape into one sample.
    X = features.reshape(
        1,
        -1
    )

    # Preserve the exact feature names
    # used when the scaler was fitted.
    X_df = pd.DataFrame(
        X,
        columns=feature_names
    )

    # Apply the SAME scaler used during training.
    X_scaled = scaler.transform(
        X_df
    )

    X_tensor = torch.tensor(
        X_scaled,
        dtype=torch.float32
    )

    with torch.no_grad():

        output = model(
            X_tensor
        )

        probabilities = torch.softmax(
            output,
            dim=1
        )

        predicted_class = int(
            torch.argmax(
                probabilities,
                dim=1
            ).item()
        )

        confidence = float(
            probabilities[
                0,
                predicted_class
            ].item()
        )

    if predicted_class == 1:

        label = "ATTACK"

    else:

        label = "BENIGN"

    return label, confidence


# ---------------------------------------------------------
# Load live CICFlowMeter CSV
# ---------------------------------------------------------
print(
    "\n[2/5] Reading CICFlowMeter CSV..."
)

csv_path = DEFAULT_CSV

if len(sys.argv) > 1:

    csv_path = sys.argv[1]

if not os.path.exists(csv_path):

    print(
        "\nERROR: CSV file not found:"
    )

    print(
        csv_path
    )

    sys.exit(1)

df = pd.read_csv(
    csv_path
)

print(
    f"      File   : {csv_path}"
)

print(
    f"      Flows  : {len(df)}"
)

print(
    f"      Columns: {len(df.columns)}"
)


# ---------------------------------------------------------
# Validate required columns
# ---------------------------------------------------------
print(
    "\n[3/5] Validating feature mapping..."
)

missing = []

for feature in feature_names:

    source = COLUMN_MAP.get(
        feature
    )

    if source is None:

        missing.append(
            f"{feature} -> NO MAPPING"
        )

    elif source not in df.columns:

        missing.append(
            f"{feature} -> {source}"
        )

if missing:

    print(
        "\nERROR: Missing feature mappings:"
    )

    for item in missing:

        print(
            "   ",
            item
        )

    sys.exit(1)

print(
    "      All 78 model features "
    "mapped successfully."
)


# ---------------------------------------------------------
# Run predictions
# ---------------------------------------------------------
print(
    "\n[4/5] Running predictions..."
)

print(
    "-" * 70
)

results = []

for index, row in df.iterrows():

    try:

        label, confidence = predict_flow(
            row
        )

        result = {

            "row": index,

            "src_ip":
                row.get(
                    "Src IP",
                    "unknown"
                ),

            "src_port":
                row.get(
                    "Src Port",
                    "unknown"
                ),

            "dst_ip":
                row.get(
                    "Dst IP",
                    "unknown"
                ),

            "dst_port":
                row.get(
                    "Dst Port",
                    "unknown"
                ),

            "protocol":
                row.get(
                    "Protocol",
                    "unknown"
                ),

            "prediction":
                label,

            "confidence":
                confidence,
        }

        results.append(
            result
        )
        
        # Send detected attacks to the
        # safe alert/response pipeline.
        if label == "ATTACK":

            alert_manager.create_alert(
                threat="Network Intrusion",
                confidence=confidence,
                source_ip=str(
                    row.get(
                        "Src IP",
                        "unknown"
                    )
                ),
                protocol=str(
                    row.get(
                        "Protocol",
                        "unknown"
                    )
                )
            )
        print(

            f"[{index:04d}] "

            f"{result['src_ip']}:"
            f"{result['src_port']} -> "

            f"{result['dst_ip']}:"
            f"{result['dst_port']} "

            f"| {result['prediction']:<7} "

            f"| confidence="
            f"{result['confidence']:.4f}"
        )

    except Exception as e:

        print(
            f"[{index:04d}] ERROR: {e}"
        )


# ---------------------------------------------------------
# Summary
# ---------------------------------------------------------
print(
    "\n" + "=" * 70
)

print(
    " PREDICTION SUMMARY"
)

print(
    "=" * 70
)

if results:

    result_df = pd.DataFrame(
        results
    )

    benign_count = int(
        (
            result_df["prediction"]
            == "BENIGN"
        ).sum()
    )

    attack_count = int(
        (
            result_df["prediction"]
            == "ATTACK"
        ).sum()
    )

    print(
        f"\nTotal flows processed : "
        f"{len(result_df)}"
    )

    print(
        f"BENIGN                : "
        f"{benign_count}"
    )

    print(
        f"ATTACK                : "
        f"{attack_count}"
    )

    print(
        "\nDetected ATTACK flows:"
    )

    attacks = result_df[
        result_df["prediction"]
        == "ATTACK"
    ]

    if len(attacks) == 0:

        print(
            "  None detected."
        )

    else:

        print(
            attacks[
                [
                    "src_ip",
                    "src_port",
                    "dst_ip",
                    "dst_port",
                    "protocol",
                    "confidence",
                ]
            ].to_string(
                index=False
            )
        )

else:

    print(
        "\nNo flows were successfully processed."
    )


# ---------------------------------------------------------
# Complete
# ---------------------------------------------------------
alert_manager.ai_worker.wait_for_completion()
print(
    "\n[5/5] Live inference test complete."
)

print(
    "=" * 70
)