"""TF-IDF fallback retriever for MITRE ATT&CK candidate techniques."""

from __future__ import annotations

from typing import Iterable

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

import config
from ingestion.parser import NormalizedAlert, alert_to_text
from mitre.loader import MitreTechnique
from retrieval.base import RetrievedTechnique


class TfidfMitreRetriever:
    """Lightweight TF-IDF cosine-similarity retriever over MITRE ATT&CK techniques."""

    def __init__(self, techniques: Iterable[MitreTechnique] | dict[str, MitreTechnique]) -> None:
        """Fit a TF-IDF index over the supplied MITRE ATT&CK techniques."""
        if isinstance(techniques, dict):
            self.techniques = list(techniques.values())
        else:
            self.techniques = list(techniques)

        if not self.techniques:
            raise ValueError("TfidfMitreRetriever requires at least one MITRE technique.")

        self._corpus = [
            f"{tech.technique_id} {tech.name} {' '.join(tech.tactics)} {tech.description}"
            for tech in self.techniques
        ]
        self._vectorizer = TfidfVectorizer(
            stop_words="english",
            ngram_range=(1, 2),
            sublinear_tf=True,
        )
        self._matrix = self._vectorizer.fit_transform(self._corpus)

    def retrieve(
        self,
        alert_or_query: NormalizedAlert | str,
        top_k: int = config.DEFAULT_TOP_K,
    ) -> list[RetrievedTechnique]:
        """Retrieve top-k candidate techniques matching an alert or query text."""
        if top_k <= 0:
            return []

        query_text = (
            alert_to_text(alert_or_query)
            if isinstance(alert_or_query, NormalizedAlert)
            else str(alert_or_query)
        )
        query_vec = self._vectorizer.transform([query_text])
        sims = cosine_similarity(query_vec, self._matrix).ravel()

        k = min(top_k, len(self.techniques))
        top_indices = sims.argsort()[::-1][:k]

        results: list[RetrievedTechnique] = []
        for rank, idx in enumerate(top_indices, start=1):
            tech = self.techniques[int(idx)]
            score = float(max(0.0, min(1.0, sims[int(idx)])))
            results.append(
                RetrievedTechnique(
                    technique_id=tech.technique_id,
                    name=tech.name,
                    description=tech.description,
                    tactics=list(tech.tactics),
                    similarity=round(score, 4),
                    rank=rank,
                    source="tfidf",
                )
            )
        return results
