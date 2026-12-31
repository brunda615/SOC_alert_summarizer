"""Alert correlation and incident grouping package."""

from grouping.deduplicator import (
    DeduplicatedAlertGroup,
    compute_alert_fingerprint,
    deduplicate_alerts,
    find_matching_suppressions,
)
from grouping.grouper import IncidentGroup, group_alerts_into_incidents
from grouping.killchain import KillChainAssessment, assess_incident_killchain

__all__ = [
    "DeduplicatedAlertGroup",
    "IncidentGroup",
    "KillChainAssessment",
    "assess_incident_killchain",
    "compute_alert_fingerprint",
    "deduplicate_alerts",
    "find_matching_suppressions",
    "group_alerts_into_incidents",
]
