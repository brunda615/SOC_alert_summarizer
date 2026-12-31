"""Central configuration for the SOC Alert Summarizer and Triage Assistant."""

from __future__ import annotations

import os
from pathlib import Path

BASE_DIR: Path = Path(__file__).resolve().parent
DATA_DIR: Path = BASE_DIR / "data"
EVALUATION_DIR: Path = BASE_DIR / "evaluation"

# MITRE ATT&CK Enterprise STIX data source and local caches
MITRE_STIX_URL: str = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
    "master/enterprise-attack/enterprise-attack.json"
)
MITRE_CACHE_PATH: Path = DATA_DIR / "enterprise-attack.json"
CHROMA_PERSIST_DIR: Path = DATA_DIR / "chroma_mitre"
CHROMA_COLLECTION_NAME: str = "mitre_attack_enterprise"
EMBEDDING_MODEL_NAME: str = "all-MiniLM-L6-v2"

# Dataset, database, feedback, and evaluation file paths
ALERTS_PATH: Path = DATA_DIR / "alerts.jsonl"
LABELS_PATH: Path = DATA_DIR / "labels.csv"
FEEDBACK_PATH: Path = DATA_DIR / "feedback.csv"
DB_PATH: Path = DATA_DIR / "soc_workbench.db"
EVAL_RESULTS_PATH: Path = EVALUATION_DIR / "results.csv"
EVAL_CONFUSION_MATRIX_PATH: Path = EVALUATION_DIR / "severity_confusion.csv"
EVAL_METADATA_PATH: Path = EVALUATION_DIR / "metadata.json"

# Case management statuses
CASE_STATUSES: tuple[str, ...] = (
    "New",
    "Investigating",
    "Escalated",
    "Closed",
    "False Positive",
)

# Local Ollama settings (100% local, no cloud APIs)
OLLAMA_BASE_URL: str = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
DEFAULT_MODEL: str = os.getenv("OLLAMA_MODEL", "llama3.2:3b")
DEFAULT_TOP_K: int = 5
DEFAULT_TEMPERATURE: float = 0.1
OLLAMA_TIMEOUT_SECONDS: int = 90
MAX_LLM_JSON_RETRIES: int = 1
HTTP_DOWNLOAD_TIMEOUT_SECONDS: int = 45

# Validation & triage schema settings
ALLOWED_SEVERITIES: tuple[str, ...] = ("Low", "Medium", "High", "Critical")

# Standard MITRE ATT&CK Enterprise kill-chain ordering
MITRE_TACTIC_ORDER: tuple[str, ...] = (
    "reconnaissance",
    "resource-development",
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact",
)

# Priority scoring configuration (0-100 scale)
SEVERITY_BASE_SCORES: dict[str, float] = {
    "Low": 15.0,
    "Medium": 35.0,
    "High": 60.0,
    "Critical": 80.0,
}
PRIORITY_RULE_LEVEL_WEIGHT: float = 1.0
PRIORITY_TECHNIQUE_WEIGHT: float = 2.5
PRIORITY_TECHNIQUE_CAP: float = 10.0
PRIORITY_FP_MULTIPLIER: float = 0.25

# Confidence scoring & human-review threshold (0-100 scale)
CONFIDENCE_THRESHOLD: float = 65.0
CONFIDENCE_BASE_SCORE: float = 40.0
CONFIDENCE_OVERLAP_WEIGHT: float = 35.0
CONFIDENCE_SIMILARITY_WEIGHT: float = 25.0
CONFIDENCE_HALLUCINATION_PENALTY: float = 20.0
CONFIDENCE_HALLUCINATION_PER_ID_PENALTY: float = 5.0
CONFIDENCE_OUT_OF_CANDIDATE_PENALTY: float = 10.0
CONFIDENCE_RETRY_PENALTY: float = 15.0
CONFIDENCE_PROMPT_INJECTION_PENALTY: float = 30.0

# IOC extraction & local watchlist categories
IOC_TYPES: tuple[str, ...] = ("ip", "domain", "hash", "username", "filepath")

# Live simulation & similar past-alert lookup
SIMULATION_DEFAULT_INTERVAL_SECONDS: float = 1.5
PAST_ALERTS_TOP_K: int = 3
PAST_ALERTS_MIN_SIMILARITY: float = 0.12

# Alert deduplication & noise-reduction settings
DEFAULT_DEDUP_WINDOW_MINUTES: int = 15

# Entity risk profiling weights (0-100 scale)
ENTITY_RISK_SEVERITY_WEIGHTS: dict[str, float] = {
    "Low": 5.0,
    "Medium": 12.0,
    "High": 22.0,
    "Critical": 32.0,
}
ENTITY_RISK_TACTIC_WEIGHT: float = 6.0
ENTITY_RISK_WATCHLIST_WEIGHT: float = 15.0
ENTITY_RISK_INJECTION_WEIGHT: float = 10.0

# Incident grouping configuration
DEFAULT_GROUPING_WINDOW_MINUTES: int = 30

# Analyst feedback configuration
FEEDBACK_TYPES: tuple[str, ...] = (
    "Correct",
    "Wrong technique",
    "Wrong severity",
    "False-positive misjudged",
)
