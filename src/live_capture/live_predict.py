import os
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import torch

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.append(str(PROJECT_ROOT))

from src.detection.model import CyberSentinelModel
from src.response.alert_manager import AlertManager


# ============================================================
# CONFIGURATION
# ============================================================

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

FEATURES_PATH = (
    PROJECT_ROOT
    / "models"
    / "cicids2017_features.pkl"
)

FLOW_CSV = (
    Path(r"C:\Users\mzaid\OneDrive\Desktop\CICFlowMeter")
    / "data"
    / "daily"
    / "2026-09-13_Flow.csv"
)

POLL_INTERVAL = 5
BATCH_SIZE = 2048


# ============================================================
# CICFLOWMETER -> CIC-IDS2017 FEATURE MAPPING
# ============================================================

COLUMN_MAP = {
    "Destination Port": "Dst Port",
    "Flow Duration": "Flow Duration",
    "Total Fwd Packets": "Total Fwd Packet",
    "Total Backward Packets": "Total Bwd packets",
    "Total Length of Fwd Packets": "Total Length of Fwd Packet",
    "Total Length of Bwd Packets": "Total Length of Bwd Packet",
    "Fwd Packet Length Max": "Fwd Packet Length Max",
    "Fwd Packet Length Min": "Fwd Packet Length Min",
    "Fwd Packet Length Mean": "Fwd Packet Length Mean",
    "Fwd Packet Length Std": "Fwd Packet Length Std",
    "Bwd Packet Length Max": "Bwd Packet Length Max",
    "Bwd Packet Length Min": "Bwd Packet Length Min",
    "Bwd Packet Length Mean": "Bwd Packet Length Mean",
    "Bwd Packet Length Std": "Bwd Packet Length Std",
    "Flow Bytes/s": "Flow Bytes/s",
    "Flow Packets/s": "Flow Packets/s",
    "Flow IAT Mean": "Flow IAT Mean",
    "Flow IAT Std": "Flow IAT Std",
    "Flow IAT Max": "Flow IAT Max",
    "Flow IAT Min": "Flow IAT Min",
    "Fwd IAT Total": "Fwd IAT Total",
    "Fwd IAT Mean": "Fwd IAT Mean",
    "Fwd IAT Std": "Fwd IAT Std",
    "Fwd IAT Max": "Fwd IAT Max",
    "Fwd IAT Min": "Fwd IAT Min",
    "Bwd IAT Total": "Bwd IAT Total",
    "Bwd IAT Mean": "Bwd IAT Mean",
    "Bwd IAT Std": "Bwd IAT Std",
    "Bwd IAT Max": "Bwd IAT Max",
    "Bwd IAT Min": "Bwd IAT Min",
    "Fwd PSH Flags": "Fwd PSH Flags",
    "Bwd PSH Flags": "Bwd PSH Flags",
    "Fwd URG Flags": "Fwd URG Flags",
    "Bwd URG Flags": "Bwd URG Flags",
    "Fwd Header Length": "Fwd Header Length",
    "Bwd Header Length": "Bwd Header Length",
    "Fwd Packets/s": "Fwd Packets/s",
    "Bwd Packets/s": "Bwd Packets/s",
    "Min Packet Length": "Packet Length Min",
    "Max Packet Length": "Packet Length Max",
    "Packet Length Mean": "Packet Length Mean",
    "Packet Length Std": "Packet Length Std",
    "Packet Length Variance": "Packet Length Variance",
    "FIN Flag Count": "FIN Flag Count",
    "SYN Flag Count": "SYN Flag Count",
    "RST Flag Count": "RST Flag Count",
    "PSH Flag Count": "PSH Flag Count",
    "ACK Flag Count": "ACK Flag Count",
    "URG Flag Count": "URG Flag Count",
    "CWE Flag Count": "CWR Flag Count",
    "ECE Flag Count": "ECE Flag Count",
    "Down/Up Ratio": "Down/Up Ratio",
    "Average Packet Size": "Average Packet Size",
    "Avg Fwd Segment Size": "Fwd Segment Size Avg",
    "Avg Bwd Segment Size": "Bwd Segment Size Avg",
    "Fwd Header Length.1": "Fwd Header Length",
    "Fwd Avg Bytes/Bulk": "Fwd Bytes/Bulk Avg",
    "Fwd Avg Packets/Bulk": "Fwd Packet/Bulk Avg",
    "Fwd Avg Bulk Rate": "Fwd Bulk Rate Avg",
    "Bwd Avg Bytes/Bulk": "Bwd Bytes/Bulk Avg",
    "Bwd Avg Packets/Bulk": "Bwd Packet/Bulk Avg",
    "Bwd Avg Bulk Rate": "Bwd Bulk Rate Avg",
    "Subflow Fwd Packets": "Subflow Fwd Packets",
    "Subflow Fwd Bytes": "Subflow Fwd Bytes",
    "Subflow Bwd Packets": "Subflow Bwd Packets",
    "Subflow Bwd Bytes": "Subflow Bwd Bytes",
    "Init_Win_bytes_forward": "FWD Init Win Bytes",
    "Init_Win_bytes_backward": "Bwd Init Win Bytes",
    "act_data_pkt_fwd": "Fwd Act Data Pkts",
    "min_seg_size_forward": "Fwd Seg Size Min",
    "Active Mean": "Active Mean",
    "Active Std": "Active Std",
    "Active Max": "Active Max",
    "Active Min": "Active Min",
    "Idle Mean": "Idle Mean",
    "Idle Std": "Idle Std",
    "Idle Max": "Idle Max",
    "Idle Min": "Idle Min",
}


# ============================================================
# MODEL LOADING
# ============================================================

def load_model():

    print("[1/5] Loading CIC-IDS2017 model...")

    scaler = joblib.load(
        SCALER_PATH
    )

    feature_names = joblib.load(
        FEATURES_PATH
    )

    checkpoint = torch.load(
        MODEL_PATH,
        map_location="cpu",
        weights_only=False
    )

    model = CyberSentinelModel(
        input_size=len(feature_names),
        num_classes=2
    )

    model.load_state_dict(
        checkpoint["model_state_dict"]
    )

    model.eval()

    print(
        f"      Model: {MODEL_PATH.name}"
    )

    print(
        f"      Features: {len(feature_names)}"
    )

    print(
        "      Device: CPU"
    )

    return (
        model,
        scaler,
        feature_names
    )


# ============================================================
# FEATURE BUILDING
# ============================================================

def build_features(
    row,
    feature_names
):

    values = []

    for feature in feature_names:

        source_column = COLUMN_MAP.get(
            feature
        )

        if source_column is None:

            raise KeyError(
                "No CICFlowMeter mapping "
                f"for feature: {feature}"
            )

        value = row.get(
            source_column,
            0
        )

        try:

            value = float(value)

        except (
            TypeError,
            ValueError
        ):

            value = 0.0

        if not np.isfinite(value):

            value = 0.0

        values.append(
            value
        )

    return np.asarray(
        values,
        dtype=np.float64
    )


# ============================================================
# PREDICTION
# ============================================================

def predict_flow(
    row,
    model,
    scaler,
    feature_names
):

    features = build_features(
        row,
        feature_names
    )

    X = pd.DataFrame(
        [features],
        columns=feature_names
    )

    X_scaled = scaler.transform(
        X
    )

    tensor = torch.tensor(
        X_scaled,
        dtype=torch.float32
    )

    with torch.no_grad():

        output = model(
            tensor
        )

        probabilities = torch.softmax(
            output,
            dim=1
        )[0]

    predicted_class = int(
        torch.argmax(
            probabilities
        ).item()
    )

    confidence = float(
        probabilities[
            predicted_class
        ].item()
    )

    if predicted_class == 1:

        prediction = "ATTACK"

    else:

        prediction = "BENIGN"

    return (
        prediction,
        confidence
    )


# ============================================================
# DISPLAY
# ============================================================

def display_prediction(
    row_number,
    row,
    prediction,
    confidence
):

    source_ip = row.get(
        "Src IP",
        "Unknown"
    )

    source_port = row.get(
        "Src Port",
        "Unknown"
    )

    destination_ip = row.get(
        "Dst IP",
        "Unknown"
    )

    destination_port = row.get(
        "Dst Port",
        "Unknown"
    )

    protocol = row.get(
        "Protocol",
        "Unknown"
    )

    print(
        "\n" + "-" * 75
    )

    print(
        f"Flow #{row_number}"
    )

    print(
        f"{source_ip}:{source_port}"
        f"  ->  "
        f"{destination_ip}:{destination_port}"
    )

    print(
        f"Protocol: {protocol}"
    )

    print(
        f"Prediction: {prediction}"
    )

    print(
        f"Confidence: "
        f"{confidence * 100:.2f}%"
    )


# ============================================================
# PROCESS NEW FLOWS
# ============================================================

def process_new_rows(
    dataframe,
    start_index,
    model,
    scaler,
    feature_names,
    alert_manager
):

    if start_index >= len(dataframe):

        return start_index

    new_rows = dataframe.iloc[
        start_index:
    ]

    print(
        f"\n📡 New flows detected: "
        f"{len(new_rows)}"
    )

    for index, row in new_rows.iterrows():

        row_number = index + 1

        try:

            prediction, confidence = (
                predict_flow(
                    row,
                    model,
                    scaler,
                    feature_names
                )
            )

            display_prediction(
                row_number,
                row,
                prediction,
                confidence
            )

            if prediction == "ATTACK":

                source_ip = str(
                    row.get(
                        "Src IP",
                        "unknown"
                    )
                )

                protocol = str(
                    row.get(
                        "Protocol",
                        "unknown"
                    )
                )

                print(
                    "\n🚨 MODEL ALERT"
                )

                print(
                    "The model classified "
                    "this flow as ATTACK."
                )

                print(
                    "⚠️ This is a model prediction, "
                    "not confirmation of malicious activity."
                )

                alert_manager.create_alert(
                    threat="Network Intrusion",
                    confidence=confidence,
                    source_ip=source_ip,
                    protocol=protocol
                )

        except Exception as error:

            print(
                f"\n⚠️ Could not process "
                f"flow #{row_number}: "
                f"{error}"
            )

    return len(dataframe)


# ============================================================
# CONTINUOUS MONITORING
# ============================================================

def monitor():

    print(
        "\n" + "=" * 75
    )

    print(
        "🛡️ CYBERSENTINEL CONTINUOUS LIVE MONITOR"
    )

    print(
        "=" * 75
    )

    print(
        "\n⚠️ SIMULATION MODE"
    )

    print(
        "All defensive responses are simulated."
    )

    print(
        "Monitoring authorized/local traffic only."
    )

    print(
        f"\nFlow file:\n{FLOW_CSV}"
    )

    print(
        f"\nPolling interval: "
        f"{POLL_INTERVAL} seconds"
    )

    model, scaler, feature_names = (
        load_model()
    )

    print(
        "\n[2/5] Starting alert manager..."
    )

    alert_manager = AlertManager()

    print(
        "\n[3/5] Waiting for CICFlowMeter flows..."
    )

    processed_rows = 0

    print(
        "\n[4/5] Continuous monitoring started."
    )

    print(
        "Press CTRL+C to stop monitoring."
    )

    try:

        while True:

            if not FLOW_CSV.exists():

                print(
                    "\n⏳ Flow CSV not found yet."
                )

                print(
                    "Waiting for CICFlowMeter..."
                )

                time.sleep(
                    POLL_INTERVAL
                )

                continue

            try:

                dataframe = pd.read_csv(
                    FLOW_CSV
                )

            except Exception as error:

                print(
                    "\n⚠️ Could not read "
                    f"flow file: {error}"
                )

                time.sleep(
                    POLL_INTERVAL
                )

                continue

            current_rows = len(
                dataframe
            )

            if current_rows < processed_rows:

                print(
                    "\n🔄 Flow file was reset "
                    "or replaced."
                )

                processed_rows = 0

            if current_rows > processed_rows:

                processed_rows = (
                    process_new_rows(
                        dataframe,
                        processed_rows,
                        model,
                        scaler,
                        feature_names,
                        alert_manager
                    )
                )

                print(
                    f"\n📊 Total flows processed: "
                    f"{processed_rows}"
                )

            else:

                print(
                    f"\r⏱ Monitoring... "
                    f"{current_rows} flows processed",
                    end="",
                    flush=True
                )

            time.sleep(
                POLL_INTERVAL
            )

    except KeyboardInterrupt:

        print(
            "\n\n🛑 Continuous monitoring stopped."
        )

        print(
            f"Total flows processed: "
            f"{processed_rows}"
        )

        print(
            "\n⏳ Waiting for queued AI analysis..."
        )

        try:

            alert_manager.ai_worker.wait_for_completion()

        except KeyboardInterrupt:

            print(
                "\n⚠️ AI analysis wait interrupted."
            )

        print(
            "\n[5/5] Monitoring session complete."
        )

        print(
            "✅ All response actions remained simulated."
        )


# ============================================================
# MAIN
# ============================================================

if __name__ == "__main__":

    monitor()