"""Shared retrieval schema for candidate MITRE ATT&CK techniques."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(slots=True)
class RetrievedTechnique:
    """A candidate MITRE ATT&CK technique returned by a retriever.

    Attributes:
        technique_id: MITRE ATT&CK ID (e.g. ``T1059.001``).
        name: Technique display name.
        description: Technique description snippet or full text.
        tactics: List of MITRE ATT&CK tactic slugs.
        similarity: Normalized relevance similarity score in ``[0.0, 1.0]``.
        rank: 1-based retrieval rank.
        source: Retriever backend name (``"chromadb"`` or ``"tfidf"``).
    """

    technique_id: str
    name: str
    description: str
    tactics: list[str] = field(default_factory=list)
    similarity: float = 0.0
    rank: int = 1
    source: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize candidate technique to a dictionary."""
        return asdict(self)
