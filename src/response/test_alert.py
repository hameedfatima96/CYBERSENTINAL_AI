from alert_manager import AlertManager


alert_manager = AlertManager()

alert_manager.create_alert(
    threat="Network Intrusion",
    confidence=0.947,
    source_ip="192.168.1.100",
    protocol="TCP"
)