"""MITRE ATT&CK STIX loader and ChromaDB index builder."""

from __future__ import annotations

from typing import Any

__all__ = [
    "MitreMitigation",
    "MitreTechnique",
    "build_or_load_chroma_collection",
    "download_stix_bundle",
    "get_mitigations_for_technique",
    "load_embedding_model",
    "load_mitre_catalog",
    "load_mitre_mitigations",
    "parse_stix_mitigations",
    "parse_stix_techniques",
]


def __getattr__(name: str) -> Any:
    """Lazily expose loader helpers without pre-importing ``mitre.loader`` under ``python -m``."""
    if name in __all__:
        from mitre import loader

        return getattr(loader, name)
    raise AttributeError(f"module 'mitre' has no attribute {name!r}")
