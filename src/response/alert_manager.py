from pathlib import Path
from datetime import datetime, timezone
import json
import sys

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.append(str(PROJECT_ROOT))

from src.threat_intelligence.enrich import ThreatIntelligence
from src.response.response_engine import ResponseEngine
from src.llm.analyst import SecurityAnalyst
from src.llm.ai_worker import AIAnalysisWorker


LOG_DIR = PROJECT_ROOT / "logs"
INCIDENT_LOG = LOG_DIR / "incidents.jsonl"

LOG_DIR.mkdir(parents=True, exist_ok=True)


class AlertManager:
    """
    Handles CyberSentinel-AI security alerts.

    Pipeline:

    Detection
        ↓
    AlertManager
        ↓
    Threat Intelligence
        ↓
    Simulated Response
        ↓
    AI Analysis Queue
        ↓
    Background AI Worker
        ↓
    Ollama Security Analyst
    """

    def __init__(self):

        self.incident_log = INCIDENT_LOG

        self.threat_intelligence = ThreatIntelligence()

        self.response_engine = ResponseEngine(
            simulation_mode=True
        )

        self.security_analyst = SecurityAnalyst()

        # Start background AI worker
        self.ai_worker = AIAnalysisWorker(
            self.security_analyst
        )

    def create_alert(
        self,
        threat="Network Intrusion",
        confidence=0.947,
        source_ip="192.168.1.100",
        protocol="TCP"
    ):

        confidence_percent = confidence * 100

        # Determine severity
        if confidence_percent >= 90:
            severity = "CRITICAL"
        elif confidence_percent >= 75:
            severity = "HIGH"
        elif confidence_percent >= 50:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        timestamp = datetime.now(timezone.utc).isoformat()

        # Threat intelligence
        intelligence = self.threat_intelligence.enrich(
            source_ip
        )

        # Create incident
        incident = {
            "timestamp": timestamp,
            "threat": threat,
            "severity": severity,
            "confidence": round(confidence_percent, 2),
            "source_ip": source_ip,
            "protocol": protocol,
            "action": "Connection flagged",
            "status": "Investigation required",
            "threat_intelligence": intelligence
        }

        # Simulated defensive response
        response = self.response_engine.respond(
            incident
        )

        incident["response"] = response
        incident["action"] = response["action"]
        incident["status"] = response["status"]

        # Save incident immediately
        with open(
            self.incident_log,
            "a",
            encoding="utf-8"
        ) as file:

            file.write(
                json.dumps(
                    incident,
                    ensure_ascii=False
                ) + "\n"
            )

        # Display alert immediately
        self.display_alert(incident)

        # Send incident to background AI queue
        self.ai_worker.submit(
            incident.copy()
        )

        return incident

    @staticmethod
    def display_alert(incident):

        print("\n" + "=" * 55)
        print("🚨 CYBERSENTINEL SECURITY ALERT")
        print("=" * 55)

        print(
            f"\nThreat: "
            f"{incident['threat']}"
        )

        print(
            f"Severity: "
            f"{incident['severity']}"
        )

        print(
            f"Confidence: "
            f"{incident['confidence']:.2f}%"
        )

        print(
            f"\nSource IP: "
            f"{incident['source_ip']}"
        )

        print(
            f"Protocol: "
            f"{incident['protocol']}"
        )

        print(
            f"Detection Time: "
            f"{incident['timestamp']}"
        )

        print(
            f"\nAction: "
            f"{incident['action']}"
        )

        print(
            f"Status: "
            f"{incident['status']}"
        )

        print("\n🔎 Threat Intelligence:")

        intelligence = incident[
            "threat_intelligence"
        ]

        validation = intelligence[
            "ip_validation"
        ]

        print(
            f"• Valid IP: "
            f"{validation['valid']}"
        )

        if validation["valid"]:

            print(
                f"• IP Version: "
                f"{validation['version']}"
            )

            print(
                f"• Private IP: "
                f"{validation['private']}"
            )

        print(
            f"• Reputation: "
            f"{intelligence['reputation']['status']}"
        )

        print(
            f"• Risk: "
            f"{intelligence['reputation']['risk']}"
        )

        print("\n🛡️ Defensive Response:")

        response = incident["response"]

        print(
            f"• Action: "
            f"{response['action']}"
        )

        print(
            f"• Status: "
            f"{response['status']}"
        )

        print("\n" + "=" * 55)


if __name__ == "__main__":

    print("\n🛡️ CYBERSENTINEL ALERT MANAGER")
    print("=" * 55)

    manager = AlertManager()

    manager.create_alert(
        threat="Network Intrusion",
        confidence=0.810556,
        source_ip="192.168.1.16",
        protocol="TCP"
    )

    print("\n✅ Alert created.")
    print(
        "The detection pipeline "
        "does not wait for the AI."
    )

    print(
        f"📊 AI jobs waiting: "
        f"{manager.ai_worker.pending_jobs()}"
    )

    # Keep the test process alive while
    # the background worker processes the AI job.
    print(
        "\n⏳ Waiting for Ollama AI analysis to finish..."
        )

    import time

    manager.ai_worker.wait_for_completion()

    print("\n✅ Test completed.")