"""Download, parse, cache, and index MITRE ATT&CK Enterprise STIX data."""

from __future__ import annotations

import argparse
import json
import logging
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

import requests

import config

if TYPE_CHECKING:
    from chromadb.api.models.Collection import Collection
    from sentence_transformers import SentenceTransformer

logger = logging.getLogger(__name__)

_EMBEDDING_MODEL_CACHE: dict[str, "SentenceTransformer"] = {}


@dataclass(slots=True)
class MitreTechnique:
    """Normalized MITRE ATT&CK Enterprise technique or sub-technique.

    Attributes:
        technique_id: MITRE ATT&CK ID (e.g. ``T1059`` or ``T1059.001``).
        name: Human-readable technique name.
        description:Cleaned technique description text.
        tactics: List of MITRE tactic slugs (e.g. ``["execution"]``).
        is_subtechnique: Whether this entry is a sub-technique.
    """

    technique_id: str
    name: str
    description: str
    tactics: list[str] = field(default_factory=list)
    is_subtechnique: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize technique to a dictionary."""
        return asdict(self)

    def to_document(self, max_description_chars: int = 1200) -> str:
        """Render a compact searchable text document for embeddings or TF-IDF."""
        tactics_str = ", ".join(self.tactics) if self.tactics else "unknown"
        desc = self.description.strip()
        if max_description_chars > 0 and len(desc) > max_description_chars:
            desc = desc[:max_description_chars].rstrip() + "..."
        return (
            f"ID: {self.technique_id}\n"
            f"Name: {self.name}\n"
            f"Tactics: {tactics_str}\n"
            f"Description: {desc}"
        )


@dataclass(slots=True)
class MitreMitigation:
    """MITRE ATT&CK course-of-action mitigation linked to a technique.

    Attributes:
        mitigation_id: MITRE mitigation ID (e.g. ``M1031``).
        name: Human-readable mitigation title.
        description: Actionable mitigation summary from the STIX relationship or COA.
        inherited_from: Parent technique ID when inherited by a sub-technique.
    """

    mitigation_id: str
    name: str
    description: str
    inherited_from: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize mitigation to a dictionary."""
        return asdict(self)


def _clean_description(raw_desc: str) -> str:
    """Remove STIX markdown citation tags and collapse whitespace."""
    if not raw_desc:
        return ""
    cleaned = re.sub(r"\(Citation:[^)]+\)", "", raw_desc)
    cleaned = re.sub(r"\s+", " ", cleaned)
    return cleaned.strip()


def download_stix_bundle(
    url: str = config.MITRE_STIX_URL,
    cache_path: Path = config.MITRE_CACHE_PATH,
    force_refresh: bool = False,
    offline_only: bool = False,
    timeout: int = config.HTTP_DOWNLOAD_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Load the MITRE ATT&CK Enterprise STIX JSON, caching locally with offline fallback.

    Args:
        url: Official MITRE ATT&CK STIX JSON download URL.
        cache_path: Local path where the STIX bundle is cached.
        force_refresh: If True, attempt download even when a local cache exists.
        offline_only: If True, never make network requests and rely only on cache.
        timeout: HTTP timeout in seconds.

    Returns:
        Parsed STIX bundle dictionary.

    Raises:
        RuntimeError: If neither network download nor local cache is available.
    """
    cache_path = Path(cache_path)

    if cache_path.exists() and not force_refresh:
        logger.info("Loading cached MITRE ATT&CK STIX data from %s", cache_path)
        return json.loads(cache_path.read_text(encoding="utf-8"))

    if offline_only:
        if cache_path.exists():
            return json.loads(cache_path.read_text(encoding="utf-8"))
        raise RuntimeError(
            f"Offline mode enabled and cached MITRE STIX file not found at {cache_path}."
        )

    try:
        logger.info("Downloading MITRE ATT&CK STIX data from %s", url)
        response = requests.get(url, timeout=timeout)
        response.raise_for_status()
        bundle = response.json()
        if not isinstance(bundle, dict) or "objects" not in bundle:
            raise ValueError("Downloaded payload is not a valid STIX bundle.")
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = cache_path.with_suffix(".tmp")
        tmp_path.write_text(json.dumps(bundle), encoding="utf-8")
        tmp_path.replace(cache_path)
        return bundle
    except Exception as exc:
        if cache_path.exists():
            logger.warning(
                "MITRE download failed (%s); falling back to cached copy at %s.",
                exc,
                cache_path,
            )
            return json.loads(cache_path.read_text(encoding="utf-8"))
        raise RuntimeError(
            f"Could not download MITRE ATT&CK STIX data from {url} and no local "
            f"cache exists at {cache_path}. Error: {exc}"
        ) from exc


def parse_stix_techniques(stix_bundle: dict[str, Any]) -> list[MitreTechnique]:
    """Parse active Enterprise techniques and sub-techniques from a STIX bundle.

    Skips revoked and deprecated attack-patterns.

    Args:
        stix_bundle: Parsed STIX JSON dictionary containing ``objects``.

    Returns:
        Sorted list of active ``MitreTechnique`` entries.
    """
    techniques_by_id: dict[str, MitreTechnique] = {}
    for obj in stix_bundle.get("objects", []):
        if not isinstance(obj, dict) or obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked") is True or obj.get("x_mitre_deprecated") is True:
            continue

        technique_id = ""
        for ref in obj.get("external_references", []):
            if isinstance(ref, dict) and ref.get("source_name") == "mitre-attack":
                ext_id = str(ref.get("external_id") or "").strip().upper()
                if ext_id.startswith("T"):
                    technique_id = ext_id
                    break
        if not technique_id:
            continue

        tactics: list[str] = []
        for phase in obj.get("kill_chain_phases", []):
            if isinstance(phase, dict) and phase.get("kill_chain_name") == "mitre-attack":
                phase_name = str(phase.get("phase_name") or "").strip()
                if phase_name and phase_name not in tactics:
                    tactics.append(phase_name)

        name = str(obj.get("name") or "").strip()
        description = _clean_description(str(obj.get("description") or ""))
        is_subtechnique = bool(obj.get("x_mitre_is_subtechnique", "." in technique_id))

        techniques_by_id[technique_id] = MitreTechnique(
            technique_id=technique_id,
            name=name,
            description=description,
            tactics=tactics,
            is_subtechnique=is_subtechnique,
        )

    return sorted(techniques_by_id.values(), key=lambda item: item.technique_id)


def load_mitre_catalog(
    url: str = config.MITRE_STIX_URL,
    cache_path: Path = config.MITRE_CACHE_PATH,
    force_refresh: bool = False,
    offline_only: bool = False,
) -> dict[str, MitreTechnique]:
    """Load active MITRE ATT&CK techniques mapped by uppercase technique ID."""
    bundle = download_stix_bundle(
        url=url,
        cache_path=cache_path,
        force_refresh=force_refresh,
        offline_only=offline_only,
    )
    techniques = parse_stix_techniques(bundle)
    return {tech.technique_id: tech for tech in techniques}


def parse_stix_mitigations(stix_bundle: dict[str, Any]) -> dict[str, list[MitreMitigation]]:
    """Parse active ``course-of-action`` mitigations mapped by MITRE technique ID."""
    objects = stix_bundle.get("objects", [])
    tech_stix_to_id: dict[str, str] = {}
    coa_by_stix: dict[str, tuple[str, str, str]] = {}

    for obj in objects:
        if not isinstance(obj, dict):
            continue
        if obj.get("revoked") is True or obj.get("x_mitre_deprecated") is True:
            continue

        obj_type = obj.get("type")
        stix_id = str(obj.get("id") or "")
        if not stix_id:
            continue

        if obj_type == "attack-pattern":
            for ref in obj.get("external_references", []):
                if isinstance(ref, dict) and ref.get("source_name") == "mitre-attack":
                    ext_id = str(ref.get("external_id") or "").strip().upper()
                    if ext_id.startswith("T"):
                        tech_stix_to_id[stix_id] = ext_id
                        break
        elif obj_type == "course-of-action":
            mit_id = ""
            for ref in obj.get("external_references", []):
                if isinstance(ref, dict) and ref.get("source_name") == "mitre-attack":
                    ext_id = str(ref.get("external_id") or "").strip().upper()
                    if ext_id.startswith("M"):
                        mit_id = ext_id
                        break
            if mit_id:
                name = str(obj.get("name") or mit_id).strip()
                desc = _clean_description(str(obj.get("description") or ""))
                coa_by_stix[stix_id] = (mit_id, name, desc)

    mitigations_by_tech: dict[str, list[MitreMitigation]] = {}
    seen_pairs: dict[str, set[str]] = {}
    for obj in objects:
        if not isinstance(obj, dict):
            continue
        if obj.get("type") != "relationship" or obj.get("relationship_type") != "mitigates":
            continue
        if obj.get("revoked") is True or obj.get("x_mitre_deprecated") is True:
            continue

        source_ref = str(obj.get("source_ref") or "")
        target_ref = str(obj.get("target_ref") or "")
        if source_ref not in coa_by_stix or target_ref not in tech_stix_to_id:
            continue

        mit_id, name, coa_desc = coa_by_stix[source_ref]
        tech_id = tech_stix_to_id[target_ref]
        rel_desc = _clean_description(str(obj.get("description") or ""))
        description = rel_desc or coa_desc

        seen = seen_pairs.setdefault(tech_id, set())
        if mit_id in seen:
            continue
        seen.add(mit_id)
        mitigations_by_tech.setdefault(tech_id, []).append(
            MitreMitigation(mitigation_id=mit_id, name=name, description=description)
        )

    for tech_id in mitigations_by_tech:
        mitigations_by_tech[tech_id].sort(key=lambda item: item.mitigation_id)
    return mitigations_by_tech


def load_mitre_mitigations(
    url: str = config.MITRE_STIX_URL,
    cache_path: Path = config.MITRE_CACHE_PATH,
    force_refresh: bool = False,
    offline_only: bool = True,
) -> dict[str, list[MitreMitigation]]:
    """Load technique -> mitigations mapping from cached MITRE STIX data."""
    bundle = download_stix_bundle(
        url=url,
        cache_path=cache_path,
        force_refresh=force_refresh,
        offline_only=offline_only,
    )
    return parse_stix_mitigations(bundle)


def get_mitigations_for_technique(
    technique_id: str,
    mitigations_map: dict[str, list[MitreMitigation]],
) -> list[MitreMitigation]:
    """Return mitigations for ``technique_id``, falling back to parent if sub-technique has none."""
    norm_id = technique_id.strip().upper()
    direct = mitigations_map.get(norm_id)
    if direct:
        return list(direct)
    if "." in norm_id:
        parent_id = norm_id.split(".", 1)[0]
        parent_items = mitigations_map.get(parent_id, [])
        return [
            MitreMitigation(
                mitigation_id=item.mitigation_id,
                name=item.name,
                description=item.description,
                inherited_from=parent_id,
            )
            for item in parent_items
        ]
    return []


def load_embedding_model(
    model_name: str = config.EMBEDDING_MODEL_NAME,
    local_files_only: bool = False,
) -> "SentenceTransformer":
    """Load and cache the local SentenceTransformer embedding model.

    Attempts an offline cache load if network access to Hugging Face fails.
    """
    if model_name in _EMBEDDING_MODEL_CACHE:
        return _EMBEDDING_MODEL_CACHE[model_name]

    from sentence_transformers import SentenceTransformer

    try:
        model = SentenceTransformer(model_name, local_files_only=local_files_only)
    except Exception as exc:
        if not local_files_only:
            logger.warning(
                "Online load for '%s' failed (%s); retrying with local_files_only=True.",
                model_name,
                exc,
            )
            model = SentenceTransformer(model_name, local_files_only=True)
        else:
            raise

    _EMBEDDING_MODEL_CACHE[model_name] = model
    return model


def build_or_load_chroma_collection(
    techniques: list[MitreTechnique] | dict[str, MitreTechnique] | None = None,
    chroma_dir: Path = config.CHROMA_PERSIST_DIR,
    collection_name: str = config.CHROMA_COLLECTION_NAME,
    embedding_model_name: str = config.EMBEDDING_MODEL_NAME,
    force_rebuild: bool = False,
    batch_size: int = 128,
) -> "Collection":
    """Build or reuse the persistent ChromaDB collection of MITRE ATT&CK techniques.

    If the collection already exists and contains indexed techniques, it is reused
    directly without re-embedding unless ``force_rebuild=True``.
    """
    import chromadb

    chroma_dir = Path(chroma_dir)
    chroma_dir.mkdir(parents=True, exist_ok=True)
    client = chromadb.PersistentClient(path=str(chroma_dir))

    # Load and validate techniques BEFORE deleting an existing collection on force_rebuild.
    technique_list: list[MitreTechnique] | None = None
    if force_rebuild:
        if techniques is None:
            catalog = load_mitre_catalog()
            technique_list = list(catalog.values())
        elif isinstance(techniques, dict):
            technique_list = list(techniques.values())
        else:
            technique_list = list(techniques)
        if not technique_list:
            raise ValueError("Cannot rebuild ChromaDB collection with zero MITRE techniques.")
        try:
            client.delete_collection(name=collection_name)
        except Exception:
            pass

    collection = client.get_or_create_collection(
        name=collection_name,
        metadata={"hnsw:space": "cosine"},
    )

    if collection.count() > 0 and not force_rebuild:
        logger.info(
            "Reusing existing ChromaDB collection '%s' (%d techniques).",
            collection_name,
            collection.count(),
        )
        return collection

    if technique_list is None:
        if techniques is None:
            catalog = load_mitre_catalog()
            technique_list = list(catalog.values())
        elif isinstance(techniques, dict):
            technique_list = list(techniques.values())
        else:
            technique_list = list(techniques)

    if not technique_list:
        raise ValueError("Cannot build ChromaDB collection with zero MITRE techniques.")

    model = load_embedding_model(embedding_model_name)
    documents = [tech.to_document() for tech in technique_list]
    embeddings = model.encode(documents, show_progress_bar=False, normalize_embeddings=True)

    for start in range(0, len(technique_list), batch_size):
        end = start + batch_size
        batch_techs = technique_list[start:end]
        batch_docs = documents[start:end]
        batch_embs = [emb.tolist() for emb in embeddings[start:end]]
        batch_ids = [tech.technique_id for tech in batch_techs]
        batch_meta = [
            {
                "technique_id": tech.technique_id,
                "name": tech.name,
                "tactics": ", ".join(tech.tactics),
                "is_subtechnique": bool(tech.is_subtechnique),
            }
            for tech in batch_techs
        ]
        collection.upsert(
            ids=batch_ids,
            documents=batch_docs,
            embeddings=batch_embs,
            metadatas=batch_meta,
        )

    logger.info(
        "Built ChromaDB collection '%s' with %d techniques.",
        collection_name,
        collection.count(),
    )
    return collection


def main() -> None:
    """CLI entry point to download MITRE ATT&CK STIX JSON and build the ChromaDB index."""
    parser = argparse.ArgumentParser(
        description="Download MITRE ATT&CK STIX JSON and build/verify local ChromaDB index."
    )
    parser.add_argument(
        "--refresh-stix",
        action="store_true",
        help="Force re-download of enterprise-attack.json from MITRE GitHub.",
    )
    parser.add_argument(
        "--rebuild-index",
        action="store_true",
        help="Force rebuild of the persistent ChromaDB vector index.",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Use cached STIX JSON only without attempting network download.",
    )
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    catalog = load_mitre_catalog(
        force_refresh=args.refresh_stix,
        offline_only=args.offline,
    )
    print(f"Loaded {len(catalog)} active MITRE ATT&CK Enterprise techniques.")
    collection = build_or_load_chroma_collection(
        techniques=catalog,
        force_rebuild=args.rebuild_index,
    )
    print(f"ChromaDB collection '{collection.name}' ready with {collection.count()} items.")


if __name__ == "__main__":
    main()
