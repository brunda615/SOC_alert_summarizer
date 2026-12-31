"""Alert ingestion package for normalizing Wazuh-style SIEM alerts."""

from ingestion.parser import NormalizedAlert, alert_to_text, parse_alert, parse_alerts, parse_timestamp

__all__ = [
    "NormalizedAlert",
    "alert_to_text",
    "parse_alert",
    "parse_alerts",
    "parse_timestamp",
]
