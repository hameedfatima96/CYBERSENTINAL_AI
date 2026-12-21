import ipaddress
from datetime import datetime, timezone


class ThreatIntelligence:

    """
    Defensive threat-intelligence enrichment.

    This module validates source IP addresses and creates
    a structured intelligence record for CyberSentinel-AI.

    External reputation providers can be integrated later.
    """

    def __init__(self):
        pass

    @staticmethod
    def validate_ip(source_ip):

        try:
            ip = ipaddress.ip_address(source_ip)

            return {
                "valid": True,
                "ip": str(ip),
                "version": ip.version,
                "private": ip.is_private,
                "loopback": ip.is_loopback,
                "reserved": ip.is_reserved
            }

        except ValueError:

            return {
                "valid": False,
                "ip": source_ip,
                "reason": "Invalid or unavailable IP address"
            }

    def enrich(self, source_ip):

        validation = self.validate_ip(source_ip)

        intelligence = {
            "timestamp": datetime.now(
                timezone.utc
            ).isoformat(),

            "source_ip": source_ip,

            "ip_validation": validation,

            "reputation": {
                "status": "NOT_CHECKED",
                "risk": "UNKNOWN"
            },

            "geolocation": {
                "status": "NOT_AVAILABLE",
                "note": (
                    "CIC-IDS2017 ML samples do not provide "
                    "source IP geolocation."
                )
            },

            "recommendation": (
                "Investigate the connection using authorized "
                "network and security telemetry."
            )
        }

        return intelligence


if __name__ == "__main__":

    print("\n🔎 CYBERSENTINEL THREAT INTELLIGENCE")
    print("=" * 60)

    ti = ThreatIntelligence()

    result = ti.enrich(
        "192.168.1.100"
    )

    print("\nSource IP:")
    print(result["source_ip"])

    print("\nIP Validation:")
    print(result["ip_validation"])

    print("\nReputation:")
    print(result["reputation"])

    print("\nGeolocation:")
    print(result["geolocation"])

    print("\nRecommendation:")
    print(result["recommendation"])

    print("\n" + "=" * 60)