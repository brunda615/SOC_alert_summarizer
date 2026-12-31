"""pytest configuration: set HF_HUB_OFFLINE=1 so sentence-transformers never attempts
network calls during the test run, eliminating retry noise and keeping tests fully local."""

from __future__ import annotations

import os

os.environ.setdefault("HF_HUB_OFFLINE", "1")
os.environ.setdefault("TRANSFORMERS_OFFLINE", "1")
