"""ChromaDB + sentence-transformers retriever for MITRE ATT&CK techniques."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import TYPE_CHECKING

import config
from ingestion.parser import NormalizedAlert, alert_to_text
from mitre.loader import (
    MitreTechnique,
    build_or_load_chroma_collection,
    load_embedding_model,
)
from retrieval.base import RetrievedTechnique

if TYPE_CHECKING:
    from chromadb.api.models.Collection import Collection

logger = logging.getLogger(__name__)


class ChromaMitreRetriever:
    """Dense embedding retriever backed by ChromaDB and all-MiniLM-L6-v2."""

    def __init__(
        self,
        catalog: dict[str, MitreTechnique] | None = None,
        chroma_dir: Path = config.CHROMA_PERSIST_DIR,
        collection_name: str = config.CHROMA_COLLECTION_NAME,
        embedding_model_name: str = config.EMBEDDING_MODEL_NAME,
        collection: "Collection | None" = None,
    ) -> None:
        """Initialize or reuse the persistent ChromaDB MITRE collection."""
        self.catalog = catalog or {}
        self.embedding_model_name = embedding_model_name
        self._model = load_embedding_model(embedding_model_name)
        self.collection = (
            collection
            if collection is not None
            else build_or_load_chroma_collection(
                techniques=self.catalog if self.catalog else None,
                chroma_dir=chroma_dir,
                collection_name=collection_name,
                embedding_model_name=embedding_model_name,
            )
        )

    def retrieve(
        self,
        alert_or_query: NormalizedAlert | str,
        top_k: int = config.DEFAULT_TOP_K,
    ) -> list[RetrievedTechnique]:
        """Embed the alert text and return the top-k candidate MITRE techniques."""
        if top_k <= 0:
            return []

        count = self.collection.count()
        if count == 0:
            return []

        query_text = (
            alert_to_text(alert_or_query)
            if isinstance(alert_or_query, NormalizedAlert)
            else str(alert_or_query)
        )
        query_embedding = self._model.encode(
            [query_text],
            show_progress_bar=False,
            normalize_embeddings=True,
        )[0].tolist()

        n_results = min(top_k, count)
        raw = self.collection.query(
            query_embeddings=[query_embedding],
            n_results=n_results,
            include=["metadatas", "documents", "distances"],
        )

        ids_list = (raw.get("ids") or [[]])[0]
        metas_list = (raw.get("metadatas") or [[]])[0]
        docs_list = (raw.get("documents") or [[]])[0]
        dists_list = (raw.get("distances") or [[]])[0]

        results: list[RetrievedTechnique] = []
        for rank, (tech_id, meta, doc, dist) in enumerate(
            zip(ids_list, metas_list, docs_list, dists_list), start=1
        ):
            norm_id = str(tech_id).strip().upper()
            tech = self.catalog.get(norm_id)
            meta = meta or {}
            tactics_raw = str(meta.get("tactics") or "")
            tactics = (
                tech.tactics
                if tech is not None
                else [item.strip() for item in tactics_raw.split(",") if item.strip()]
            )
            name = tech.name if tech is not None else str(meta.get("name") or norm_id)
            description = tech.description if tech is not None else str(doc or "")
            # Chroma cosine distance is 1 - cosine_similarity
            similarity = float(max(0.0, min(1.0, 1.0 - float(dist))))
            results.append(
                RetrievedTechnique(
                    technique_id=norm_id,
                    name=name,
                    description=description,
                    tactics=list(tactics),
                    similarity=round(similarity, 4),
                    rank=rank,
                    source="chromadb",
                )
            )
        return results
