"""Benchmark prompt-only vs. TF-IDF RAG vs. ChromaDB embedding RAG on labeled alerts."""

from __future__ import annotations

import argparse
import copy
import csv
import json
import re
import statistics
import time
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

import pandas as pd

import config
from ingestion.parser import NormalizedAlert, alert_to_text, parse_alerts
from llm.ollama_client import OllamaClient, OllamaInvalidJSONError
from mitre.loader import MitreTechnique, load_mitre_catalog
from pipeline import triage_alert
from retrieval.tfidf_retriever import TfidfMitreRetriever
from retrieval.vector_retriever import ChromaMitreRetriever

_FORBIDDEN_ALERT_KEYS = frozenset(
    {"ground_truth_techniques", "is_false_positive", "ground_truth_severity", "scenario", "analyst_verdict", "feedback_type"}
)
_MITRE_ID_RE = re.compile(r"\bT1\d{3}(?:\.\d{3})?\b", re.IGNORECASE)


def _scrub_mitre_ids_in_obj(value: Any) -> Any:
    """Recursively remove inline MITRE technique IDs from dict/list/str copies."""
    if isinstance(value, str):
        return _MITRE_ID_RE.sub("[MITRE-ID-REMOVED]", value)
    if isinstance(value, list):
        return [_scrub_mitre_ids_in_obj(item) for item in value]
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for k, v in value.items():
            if str(k).strip().lower() == "mitre":
                continue
            cleaned[k] = _scrub_mitre_ids_in_obj(v)
        return cleaned
    return value


def strip_rule_mitre_hints(alert: NormalizedAlert) -> NormalizedAlert:
    """Return a copy of ``alert`` with all MITRE ID hints removed from every field."""
    raw_copy = _scrub_mitre_ids_in_obj(copy.deepcopy(alert.raw_alert)) if isinstance(alert.raw_alert, dict) else {}
    return replace(
        alert,
        rule_mitre_ids=[],
        rule_description=_MITRE_ID_RE.sub("[MITRE-ID-REMOVED]", alert.rule_description),
        full_log=_MITRE_ID_RE.sub("[MITRE-ID-REMOVED]", alert.full_log),
        raw_alert=raw_copy,
    )


def check_alert_for_label_leakage(alert: NormalizedAlert) -> list[str]:
    """Check raw alert fields for forbidden ground-truth or feedback keys."""
    found: list[str] = []
    if isinstance(alert.raw_alert, dict):
        for key in alert.raw_alert.keys():
            if str(key).strip().lower() in _FORBIDDEN_ALERT_KEYS:
                found.append(str(key))
        rule = alert.raw_alert.get("rule")
        if isinstance(rule, dict):
            for key in rule.keys():
                if str(key).strip().lower() in _FORBIDDEN_ALERT_KEYS:
                    found.append(f"rule.{key}")
    return found


def compute_severity_confusion_matrix(
    records: list[dict[str, Any]],
) -> pd.DataFrame:
    """Build a 4×4 severity confusion matrix (rows=ground truth, cols=predicted)."""
    levels = list(config.ALLOWED_SEVERITIES)
    matrix = {gt: {pred: 0 for pred in levels} for gt in levels}
    for rec in records:
        if rec.get("json_error"):
            continue
        gt_sev = str(rec.get("gt_severity") or "Medium").strip().capitalize()
        pred_sev = str(rec.get("pred_severity") or "Medium").strip().capitalize()
        if gt_sev not in matrix:
            gt_sev = "Medium"
        if pred_sev not in matrix[gt_sev]:
            pred_sev = "Medium"
        matrix[gt_sev][pred_sev] += 1
    return pd.DataFrame.from_dict(matrix, orient="index", columns=levels)


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = (len(ordered) - 1) * pct
    low = int(idx)
    high = min(low + 1, len(ordered) - 1)
    frac = idx - low
    return ordered[low] * (1.0 - frac) + ordered[high] * frac

CONFIG_NAMES: tuple[tuple[str, str], ...] = (
    ("prompt_only", "(a) Prompt-Only (No Retrieval)"),
    ("tfidf", "(b) TF-IDF Retrieval + LLM"),
    ("chromadb", "(c) Embedding (ChromaDB) + LLM"),
)


def load_ground_truth_labels(labels_path: Path = config.LABELS_PATH) -> dict[str, dict[str, Any]]:
    """Load ground-truth MITRE IDs, false-positive flag, and severity keyed by alert_id."""
    labels_path = Path(labels_path)
    if not labels_path.exists():
        raise FileNotFoundError(f"Ground-truth labels file not found: {labels_path}")

    labels: dict[str, dict[str, Any]] = {}
    with labels_path.open("r", newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            alert_id = str(row["alert_id"]).strip()
            raw_techs = str(row.get("ground_truth_techniques") or "").strip()
            techs = {
                item.strip().upper()
                for item in raw_techs.split(";")
                if item.strip()
            }
            fp_raw = str(row.get("is_false_positive") or "false").strip().lower()
            is_fp = fp_raw in {"true", "1", "yes"}
            labels[alert_id] = {
                "scenario": str(row.get("scenario") or ""),
                "techniques": techs,
                "is_false_positive": is_fp,
                "severity": str(row.get("ground_truth_severity") or "Medium").strip(),
            }
    return labels


def compute_eval_metrics(
    records: list[dict[str, Any]],
    total_elapsed: float,
) -> dict[str, Any]:
    """Compute technique P/R/F1, hallucination rate, FP accuracy, severity agreement, and latency."""
    tp = 0
    fp = 0
    fn = 0
    total_raw_preds = 0
    total_hallucinated = 0
    fp_matches = 0
    sev_matches = 0
    json_failures = 0
    fp_tp = 0
    fp_fp = 0
    fp_tn = 0
    fp_fn = 0
    llm_latencies: list[float] = []
    total_latencies: list[float] = []

    for rec in records:
        if "total_latency_seconds" in rec:
            total_latencies.append(float(rec["total_latency_seconds"]))
        if rec.get("json_error"):
            json_failures += 1
            continue

        if "llm_latency_seconds" in rec:
            llm_latencies.append(float(rec["llm_latency_seconds"]))

        gt_techs: set[str] = rec["gt_techniques"]
        pred_techs: set[str] = rec["pred_techniques"]
        tp += len(gt_techs & pred_techs)
        fp += len(pred_techs - gt_techs)
        fn += len(gt_techs - pred_techs)

        total_raw_preds += int(rec.get("raw_pred_count", 0))
        total_hallucinated += int(rec.get("hallucinated_count", 0))

        gt_fp = bool(rec["gt_fp"])
        pred_fp = bool(rec["pred_fp"])
        if pred_fp == gt_fp:
            fp_matches += 1
        if gt_fp and pred_fp:
            fp_tp += 1
        elif not gt_fp and pred_fp:
            fp_fp += 1
        elif not gt_fp and not pred_fp:
            fp_tn += 1
        else:
            fp_fn += 1

        if str(rec["pred_severity"]).lower() == str(rec["gt_severity"]).lower():
            sev_matches += 1

    valid_count = len(records) - json_failures
    evaluated = max(1, valid_count)
    if tp + fp == 0:
        precision = 1.0 if fn == 0 else 0.0
    else:
        precision = tp / (tp + fp)

    recall = 1.0 if (tp + fn) == 0 else tp / (tp + fn)
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0

    hallucination_rate = (
        (total_hallucinated / total_raw_preds) if total_raw_preds > 0 else 0.0
    )
    avg_total = (
        statistics.mean(total_latencies)
        if total_latencies
        else (total_elapsed / max(1, len(records)))
    )
    median_total = statistics.median(total_latencies) if total_latencies else avg_total
    p95_total = _percentile(total_latencies, 0.95) if total_latencies else avg_total
    avg_llm = statistics.mean(llm_latencies) if llm_latencies else 0.0

    return {
        "alerts_evaluated": len(records),
        "valid_responses": valid_count,
        "json_errors": json_failures,
        "json_error_rate": round(json_failures / max(1, len(records)), 4),
        "technique_precision": round(precision, 4),
        "technique_recall": round(recall, 4),
        "technique_f1": round(f1, 4),
        "total_raw_predictions": total_raw_preds,
        "hallucinated_id_rate": round(hallucination_rate, 4),
        "hallucinated_id_count": total_hallucinated,
        "fp_detection_accuracy": round(fp_matches / evaluated, 4),
        "fp_tp": fp_tp,
        "fp_fp": fp_fp,
        "fp_tn": fp_tn,
        "fp_fn": fp_fn,
        "severity_agreement": round(sev_matches / evaluated, 4),
        "avg_seconds_per_alert": round(avg_total, 4),
        "median_seconds_per_alert": round(median_total, 4),
        "p95_seconds_per_alert": round(p95_total, 4),
        "avg_llm_seconds_per_alert": round(avg_llm, 4),
    }


def run_evaluation(
    alerts_path: Path = config.ALERTS_PATH,
    labels_path: Path = config.LABELS_PATH,
    results_path: Path = config.EVAL_RESULTS_PATH,
    models: list[str] | None = None,
    top_k: int = config.DEFAULT_TOP_K,
    temperature: float = config.DEFAULT_TEMPERATURE,
    limit: int | None = None,
    mitre_catalog: Mapping[str, MitreTechnique] | None = None,
    llm_client: OllamaClient | None = None,
    chroma_retriever: ChromaMitreRetriever | None = None,
    tfidf_retriever: TfidfMitreRetriever | None = None,
    progress_callback: Callable[[str, int, int], None] | None = None,
    strip_mitre_hints: bool = False,
    confusion_matrix_path: Path | None = None,
    metadata_path: Path | None = None,
    predictions_path: Path | None = None,
    dataset_type: str | None = None,
) -> pd.DataFrame:
    """Run all three retrieval configurations on identical labeled alerts and save metrics.

    Anti-leakage guarantees:
      - Never reads SQLite past alerts, case statuses, analyst notes, or feedback.
      - Never passes ground-truth labels (``labels.csv``) into retrieval or LLM prompts.
      - Checks alert payloads for forbidden ground-truth/feedback keys.
      - When ``strip_mitre_hints=True``, strips ``rule.mitre`` hints AND inline ``T1xxx``
        mentions across all fields seen by retrievers and the LLM, verifying zero leakage.
    """
    catalog = dict(mitre_catalog) if mitre_catalog is not None else load_mitre_catalog()
    alerts: list[NormalizedAlert] = parse_alerts(alerts_path)
    labels = load_ground_truth_labels(labels_path)

    if dataset_type is None:
        try:
            is_default_synth = Path(alerts_path).resolve() == Path(config.ALERTS_PATH).resolve()
        except OSError:
            is_default_synth = False
        active_dataset_type = "synthetic" if is_default_synth else "manual"
    else:
        active_dataset_type = dataset_type.strip().lower() or "manual"

    labeled_alerts = [alert for alert in alerts if alert.alert_id in labels]
    if limit is not None and limit > 0:
        labeled_alerts = labeled_alerts[:limit]

    if not labeled_alerts:
        raise ValueError("No alerts matched IDs in ground-truth labels.csv.")

    # Fail loudly if any alert payload contains ground-truth or feedback leakage keys
    leakage_issues: list[str] = []
    for alert in labeled_alerts:
        bad_keys = check_alert_for_label_leakage(alert)
        if bad_keys:
            leakage_issues.append(f"{alert.alert_id}: {', '.join(bad_keys)}")
    if leakage_issues:
        raise ValueError(
            "Potential label/feedback leakage detected in evaluation alerts: "
            + "; ".join(leakage_issues[:5])
        )

    rule_hint_count = sum(1 for a in labeled_alerts if a.rule_mitre_ids)
    inline_hint_count = sum(
        1 for a in labeled_alerts if _MITRE_ID_RE.search(f"{a.rule_description}\n{a.full_log}")
    )
    eval_alerts = (
        [strip_rule_mitre_hints(a) for a in labeled_alerts]
        if strip_mitre_hints
        else labeled_alerts
    )

    if strip_mitre_hints:
        remaining = [a.alert_id for a in eval_alerts if _MITRE_ID_RE.search(alert_to_text(a))]
        if remaining:
            raise ValueError(
                f"MITRE ID hint stripping failed; remaining IDs in: {remaining[:5]}"
            )

    model_list = [m.strip() for m in (models or [config.DEFAULT_MODEL]) if m.strip()]
    if not model_list:
        model_list = [config.DEFAULT_MODEL]

    # Lazily initialize retrievers only when needed
    tfidf_inst: TfidfMitreRetriever | None = tfidf_retriever
    chroma_inst: ChromaMitreRetriever | None = chroma_retriever

    rows: list[dict[str, Any]] = []
    prediction_rows: list[dict[str, Any]] = []
    confusion_rows: list[dict[str, Any]] = []
    evaluated_id_sets: list[tuple[str, ...]] = []
    total_steps = len(model_list) * len(CONFIG_NAMES) * len(eval_alerts)
    completed_steps = 0

    for model_name in model_list:
        client = llm_client or OllamaClient(model=model_name, temperature=temperature)
        for method_key, method_label in CONFIG_NAMES:
            if method_key == "tfidf" and tfidf_inst is None:
                tfidf_inst = TfidfMitreRetriever(catalog)
            if method_key == "chromadb" and chroma_inst is None:
                chroma_inst = ChromaMitreRetriever(catalog=catalog)

            records: list[dict[str, Any]] = []
            seen_ids: list[str] = []
            start_t = time.perf_counter()

            for alert in eval_alerts:
                gt = labels[alert.alert_id]
                seen_ids.append(alert.alert_id)
                alert_start = time.perf_counter()
                try:
                    triaged = triage_alert(
                        alert=alert,
                        mitre_catalog=catalog,
                        llm_client=client,
                        retrieval_method=method_key,
                        top_k=top_k,
                        temperature=temperature,
                        model=model_name,
                        chroma_retriever=chroma_inst if method_key == "chromadb" else None,
                        tfidf_retriever=tfidf_inst if method_key == "tfidf" else None,
                        allow_retrieval_fallback=False,
                        watchlist_entries=None,  # never leak local watchlist into benchmark
                    )
                    total_lat = time.perf_counter() - alert_start
                    pred_techs = set(triaged.validation.techniques)
                    gt_techs = set(gt["techniques"])
                    rec = {
                        "alert_id": alert.alert_id,
                        "gt_techniques": gt_techs,
                        "pred_techniques": pred_techs,
                        "raw_pred_count": len(triaged.validation.raw_techniques),
                        "hallucinated_count": len(triaged.validation.hallucinated_ids),
                        "gt_fp": gt["is_false_positive"],
                        "pred_fp": triaged.validation.likely_false_positive,
                        "gt_severity": gt["severity"],
                        "pred_severity": triaged.validation.severity,
                        "llm_latency_seconds": triaged.latency_seconds,
                        "total_latency_seconds": total_lat,
                        "json_error": False,
                    }
                    records.append(rec)
                    prediction_rows.append(
                        {
                            "model": model_name,
                            "config_key": method_key,
                            "configuration": method_label,
                            "alert_id": alert.alert_id,
                            "scenario": gt.get("scenario", ""),
                            "gt_techniques": ";".join(sorted(gt_techs)),
                            "pred_techniques": ";".join(sorted(pred_techs)),
                            "hallucinated_ids": ";".join(triaged.validation.hallucinated_ids),
                            "out_of_candidates_ids": ";".join(triaged.validation.out_of_candidates_ids),
                            "technique_exact_match": (pred_techs == gt_techs),
                            "technique_any_hit": bool(pred_techs & gt_techs) if gt_techs else (len(pred_techs) == 0),
                            "gt_fp": bool(gt["is_false_positive"]),
                            "pred_fp": bool(triaged.validation.likely_false_positive),
                            "fp_error": (bool(triaged.validation.likely_false_positive) != bool(gt["is_false_positive"])),
                            "gt_severity": gt["severity"],
                            "pred_severity": triaged.validation.severity,
                            "severity_error": (str(triaged.validation.severity).lower() != str(gt["severity"]).lower()),
                            "confidence_score": float(triaged.confidence.score),
                            "needs_human_review": bool(triaged.confidence.needs_human_review),
                            "retried": bool(triaged.retried),
                            "json_error": False,
                            "llm_latency_seconds": round(float(triaged.latency_seconds), 4),
                            "total_latency_seconds": round(float(total_lat), 4),
                            "summary": triaged.validation.summary[:240],
                        }
                    )
                except OllamaInvalidJSONError:
                    total_lat = time.perf_counter() - alert_start
                    gt_techs = set(gt["techniques"])
                    records.append(
                        {
                            "alert_id": alert.alert_id,
                            "gt_techniques": gt_techs,
                            "pred_techniques": set(),
                            "raw_pred_count": 0,
                            "hallucinated_count": 0,
                            "gt_fp": gt["is_false_positive"],
                            "pred_fp": False,
                            "gt_severity": gt["severity"],
                            "pred_severity": "Medium",
                            "total_latency_seconds": total_lat,
                            "json_error": True,
                        }
                    )
                    prediction_rows.append(
                        {
                            "model": model_name,
                            "config_key": method_key,
                            "configuration": method_label,
                            "alert_id": alert.alert_id,
                            "scenario": gt.get("scenario", ""),
                            "gt_techniques": ";".join(sorted(gt_techs)),
                            "pred_techniques": "",
                            "hallucinated_ids": "",
                            "out_of_candidates_ids": "",
                            "technique_exact_match": False,
                            "technique_any_hit": False,
                            "gt_fp": bool(gt["is_false_positive"]),
                            "pred_fp": False,
                            "fp_error": True,
                            "gt_severity": gt["severity"],
                            "pred_severity": "JSON_ERROR",
                            "severity_error": True,
                            "confidence_score": 0.0,
                            "needs_human_review": True,
                            "retried": True,
                            "json_error": True,
                            "llm_latency_seconds": 0.0,
                            "total_latency_seconds": round(float(total_lat), 4),
                            "summary": "",
                        }
                    )

                completed_steps += 1
                if progress_callback is not None:
                    progress_callback(f"{model_name} | {method_label}", completed_steps, total_steps)

            elapsed = time.perf_counter() - start_t
            evaluated_id_sets.append(tuple(seen_ids))
            metrics = compute_eval_metrics(records, total_elapsed=elapsed)
            rows.append(
                {
                    "model": model_name,
                    "config_key": method_key,
                    "configuration": method_label,
                    "dataset_type": active_dataset_type,
                    "strip_mitre_hints": bool(strip_mitre_hints),
                    **metrics,
                }
            )
            cm_df = compute_severity_confusion_matrix(records)
            for gt_sev in cm_df.index:
                for pred_sev in cm_df.columns:
                    confusion_rows.append(
                        {
                            "model": model_name,
                            "config_key": method_key,
                            "configuration": method_label,
                            "ground_truth_severity": gt_sev,
                            "predicted_severity": pred_sev,
                            "count": int(cm_df.loc[gt_sev, pred_sev]),
                        }
                    )

    identical_sets = len(set(evaluated_id_sets)) == 1
    if not identical_sets:
        raise RuntimeError("Configurations did not evaluate the exact same alert ID set.")

    df = pd.DataFrame(rows)
    results_path = Path(results_path)
    results_path.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(results_path, index=False)

    cm_path = Path(confusion_matrix_path) if confusion_matrix_path is not None else (results_path.parent / config.EVAL_CONFUSION_MATRIX_PATH.name)
    pd.DataFrame(confusion_rows).to_csv(cm_path, index=False)

    pred_path = Path(predictions_path) if predictions_path is not None else (results_path.parent / "predictions.csv")
    pd.DataFrame(prediction_rows).to_csv(pred_path, index=False)

    meta_path = Path(metadata_path) if metadata_path is not None else (results_path.parent / config.EVAL_METADATA_PATH.name)
    metadata = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "data_source": active_dataset_type,
        "dataset_note": (
            "Benchmark uses synthetic Wazuh-style alerts generated by data/generate_alerts.py. "
            "Results measure relative pipeline behavior and are NOT real production SOC accuracy."
            if active_dataset_type == "synthetic"
            else "Benchmark uses a separate custom/hand-written alert set provided via --alerts / --labels."
        ),
        "alerts_path": str(alerts_path),
        "labels_path": str(labels_path),
        "alerts_per_config": len(eval_alerts),
        "alert_ids_identical_across_configs": identical_sets,
        "models": model_list,
        "top_k": int(top_k),
        "temperature": float(temperature),
        "strip_mitre_hints": bool(strip_mitre_hints),
        "raw_alerts_with_rule_mitre_hints": rule_hint_count,
        "raw_alerts_with_inline_mitre_ids": inline_hint_count,
        "verified_zero_mitre_ids_after_strip": bool(strip_mitre_hints),
        "predictions_path": str(pred_path),
        "leakage_guards": {
            "sqlite_used": False,
            "analyst_feedback_used": False,
            "watchlist_used": False,
            "labels_passed_to_model": False,
            "forbidden_keys_checked": sorted(_FORBIDDEN_ALERT_KEYS),
        },
    }
    meta_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    return df


def main() -> None:
    """CLI entry point to run the 3-configuration evaluation benchmark."""
    parser = argparse.ArgumentParser(
        description="Evaluate prompt-only vs. TF-IDF RAG vs. ChromaDB RAG on labeled alerts."
    )
    parser.add_argument(
        "--models",
        nargs="+",
        default=[config.DEFAULT_MODEL],
        help="One or more local Ollama models to evaluate (e.g. llama3.2:3b qwen2.5:3b).",
    )
    parser.add_argument("--top-k", type=int, default=config.DEFAULT_TOP_K, help="Top-k candidates.")
    parser.add_argument(
        "--temperature",
        type=float,
        default=config.DEFAULT_TEMPERATURE,
        help="Ollama sampling temperature.",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Optional alert limit for faster test runs.",
    )
    parser.add_argument(
        "--strip-rule-mitre-hints",
        action="store_true",
        help="Strip rule-provided MITRE IDs and inline T1xxx IDs before retrieval/prompting.",
    )
    parser.add_argument(
        "--alerts",
        type=Path,
        default=config.ALERTS_PATH,
        help="Path to alerts JSON/JSONL file (default: synthetic data/alerts.jsonl).",
    )
    parser.add_argument(
        "--labels",
        type=Path,
        default=config.LABELS_PATH,
        help="Path to matching ground-truth labels CSV (default: synthetic data/labels.csv).",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="Directory to write results.csv, predictions.csv, severity_confusion.csv, metadata.json.",
    )
    parser.add_argument(
        "--dataset-type",
        type=str,
        default=None,
        help="Label stored in metadata/results (auto: 'synthetic' for default path, else 'manual').",
    )
    args = parser.parse_args()

    out_dir = Path(args.output_dir) if args.output_dir is not None else config.EVALUATION_DIR
    results_path = out_dir / "results.csv"
    cm_path = out_dir / "severity_confusion.csv"
    pred_path = out_dir / "predictions.csv"
    meta_path = out_dir / "metadata.json"

    df = run_evaluation(
        alerts_path=args.alerts,
        labels_path=args.labels,
        results_path=results_path,
        models=args.models,
        top_k=args.top_k,
        temperature=args.temperature,
        limit=args.limit,
        strip_mitre_hints=args.strip_rule_mitre_hints,
        confusion_matrix_path=cm_path,
        metadata_path=meta_path,
        predictions_path=pred_path,
        dataset_type=args.dataset_type,
    )
    ds_label = df["dataset_type"].iloc[0].upper() if not df.empty else "UNKNOWN"
    print(f"\n=== SOC Triage Evaluation Results ({ds_label} DATA) ===")
    print(df.to_string(index=False))
    print(f"\nSaved results to: {results_path}")
    print(f"Saved per-alert predictions to: {pred_path}")
    print(f"Saved severity confusion matrix to: {cm_path}")
    print(f"Saved audit metadata to: {meta_path}")


if __name__ == "__main__":
    main()
