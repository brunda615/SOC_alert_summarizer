"""Confidence scoring and human-review flagging for RAG-backed alert triage."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Sequence

import config
from retrieval.base import RetrievedTechnique


@dataclass(slots=True)
class ConfidenceResult:
    """Confidence assessment and human-review flag for a single triage prediction.

    Attributes:
        score: Confidence score in ``[0.0, 100.0]``.
        needs_human_review: True when ``score < threshold``.
        overlap_ratio: Fraction of chosen techniques found in retrieved top-k candidates.
        avg_similarity: Mean retrieval similarity among overlapping chosen techniques.
        reasons: Human-readable breakdown of positive/negative scoring factors.
    """

    score: float
    needs_human_review: bool
    overlap_ratio: float
    avg_similarity: float
    reasons: list[str] = field(default_factory=list)
    components: dict[str, float] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize confidence metadata to a dictionary."""
        return asdict(self)


def compute_confidence(
    chosen_techniques: Sequence[str],
    candidates: Sequence[RetrievedTechnique],
    hallucinated_ids: Sequence[str] = (),
    retried: bool = False,
    likely_false_positive: bool = False,
    threshold: float = config.CONFIDENCE_THRESHOLD,
    out_of_candidates_ids: Sequence[str] = (),
    injection_flagged: bool = False,
    injection_patterns: Sequence[str] = (),
) -> ConfidenceResult:
    """Compute a 0-100 confidence score and human-review flag for a triage result.

    Factors considered:
      - Overlap between the model's chosen valid techniques and the top-k candidates.
      - Retrieval similarity of the chosen techniques.
      - Penalty when hallucinated MITRE IDs had to be removed.
      - Penalty when valid IDs were picked outside the retrieved candidates.
      - Penalty when the LLM required a JSON repair retry.
      - Penalty and forced human-review flag when prompt-injection patterns appear.
    """
    reasons: list[str] = []
    norm_chosen = [str(tid).strip().upper() for tid in chosen_techniques if str(tid).strip()]
    cand_sim_map: dict[str, float] = {}
    for cand in candidates:
        tid = cand.technique_id.strip().upper()
        cand_sim_map[tid] = max(cand_sim_map.get(tid, 0.0), float(cand.similarity))

    if norm_chosen:
        if cand_sim_map:
            matched = [tid for tid in norm_chosen if tid in cand_sim_map]
            overlap_ratio = len(matched) / len(norm_chosen)
            avg_similarity = (
                sum(cand_sim_map[tid] for tid in matched) / len(matched)
                if matched
                else 0.0
            )
            reasons.append(
                f"{len(matched)}/{len(norm_chosen)} chosen techniques present in top-k candidates "
                f"(avg similarity {avg_similarity:.2f})."
            )
        else:
            overlap_ratio = 0.0
            avg_similarity = 0.0
            reasons.append("No retrieved candidates available to ground chosen techniques.")
    elif likely_false_positive:
        overlap_ratio = 0.8
        avg_similarity = 0.5
        reasons.append("Alert flagged as likely false positive with no attack techniques.")
    else:
        overlap_ratio = 0.0
        avg_similarity = 0.0
        reasons.append("Alert was not marked benign, yet no valid MITRE techniques were mapped.")

    base_pts = round(float(config.CONFIDENCE_BASE_SCORE), 2)
    overlap_pts = round(overlap_ratio * config.CONFIDENCE_OVERLAP_WEIGHT, 2)
    similarity_pts = round(avg_similarity * config.CONFIDENCE_SIMILARITY_WEIGHT, 2)
    hallucination_penalty = 0.0
    out_of_candidate_penalty = 0.0
    retry_penalty = 0.0
    injection_penalty = 0.0

    score = base_pts + overlap_pts + similarity_pts

    if hallucinated_ids:
        hallucination_penalty = -round(
            config.CONFIDENCE_HALLUCINATION_PENALTY
            + config.CONFIDENCE_HALLUCINATION_PER_ID_PENALTY * len(hallucinated_ids),
            2,
        )
        score += hallucination_penalty
        reasons.append(
            f"Removed {len(hallucinated_ids)} hallucinated MITRE ID(s) ({hallucination_penalty:.0f} pts)."
        )

    if out_of_candidates_ids:
        out_of_candidate_penalty = -round(float(config.CONFIDENCE_OUT_OF_CANDIDATE_PENALTY), 2)
        score += out_of_candidate_penalty
        reasons.append(
            f"{len(out_of_candidates_ids)} valid ID(s) came from outside retrieved candidates "
            f"({out_of_candidate_penalty:.0f} pts): {', '.join(out_of_candidates_ids)}."
        )

    if retried:
        retry_penalty = -round(float(config.CONFIDENCE_RETRY_PENALTY), 2)
        score += retry_penalty
        reasons.append(
            f"LLM output required JSON format retry ({retry_penalty:.0f} pts)."
        )

    if injection_flagged:
        injection_penalty = -round(float(config.CONFIDENCE_PROMPT_INJECTION_PENALTY), 2)
        score += injection_penalty
        pat_text = f" ({', '.join(injection_patterns)})" if injection_patterns else ""
        reasons.append(
            f"Possible prompt injection detected in untrusted alert fields{pat_text} "
            f"({injection_penalty:.0f} pts; forced human review)."
        )

    clamped_score = round(max(0.0, min(100.0, score)), 2)
    needs_review = bool(injection_flagged or (clamped_score < float(threshold)))
    if clamped_score < float(threshold):
        reasons.append(f"Score {clamped_score:.1f} is below review threshold ({threshold:.1f}).")

    components = {
        "base": base_pts,
        "candidate_overlap": overlap_pts,
        "retrieval_similarity": similarity_pts,
        "hallucination_penalty": hallucination_penalty,
        "out_of_candidate_penalty": out_of_candidate_penalty,
        "retry_penalty": retry_penalty,
        "prompt_injection_penalty": injection_penalty,
        "threshold": round(float(threshold), 2),
        "final_score": clamped_score,
    }

    return ConfidenceResult(
        score=clamped_score,
        needs_human_review=needs_review,
        overlap_ratio=round(overlap_ratio, 4),
        avg_similarity=round(avg_similarity, 4),
        reasons=reasons,
        components=components,
    )
