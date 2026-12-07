#!/usr/bin/env python3
"""
ai/training/evaluate_live.py

Baseline evaluation of the CURRENT deployed Random Forest model on the live Mininet
dataset (data/live_dataset.csv).

Loads model artifacts exactly like ShapExplainer (preprocessor.joblib +
rf_intrusion_detector.joblib), evaluates the test split and all runs, computes
overall classification metrics + per-scenario breakdown (FPR for benign scenarios,
recall for attack scenarios), and writes results to reports/baseline_live_metrics.json.
"""

from __future__ import annotations

import os
import sys
import json
import argparse
import logging
from pathlib import Path
from typing import Dict, Any, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import joblib
import numpy as np
import pandas as pd

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-7s | %(message)s",
    datefmt="%H:%M:%S"
)
logger = logging.getLogger("evaluate_live")

MODEL_FEATURE_NAMES = [
    "Protocol",
    "Flow Duration",
    "Tot Fwd Pkts",
    "TotLen Fwd Pkts",
    "Flow Byts/s",
    "Flow Pkts/s",
    "Fwd Pkt Len Mean",
]


def load_model_and_preprocessor(models_dir: Path) -> Tuple[Any, Any]:
    """Loads preprocessor and model exactly as ShapExplainer does."""
    preprocessor_path = models_dir / "preprocessor.joblib"
    rf_model_path = models_dir / "rf_intrusion_detector.joblib"

    if not preprocessor_path.exists():
        raise FileNotFoundError(f"Preprocessor artifact not found at {preprocessor_path}")
    if not rf_model_path.exists():
        raise FileNotFoundError(f"Model artifact not found at {rf_model_path}")

    from ai.training.preprocessor import IntrusionPreprocessor
    preprocessor = IntrusionPreprocessor.load(str(preprocessor_path))
    model = joblib.load(rf_model_path)
    return model, preprocessor


def parse_label_series(labels: pd.Series) -> np.ndarray:
    """
    Parses labels into a binary 0/1 integer numpy array:
    0 = benign, 1 = attack.
    Supports 'benign'/'attack' (case-insensitive string) or 0/1 (int, float, string).
    Fails with a clear ValueError on unknown/missing labels, or if a class is absent.
    """
    y_true = []
    for idx, val in labels.items():
        if pd.isna(val):
            raise ValueError(f"Missing label at row index {idx}")
        if isinstance(val, (int, np.integer)):
            if val in (0, 1):
                y_true.append(int(val))
            else:
                raise ValueError(f"Unknown integer label '{val}' at row index {idx} (expected 0 or 1)")
        elif isinstance(val, (float, np.floating)):
            if val in (0.0, 1.0):
                y_true.append(int(val))
            else:
                raise ValueError(f"Unknown float label '{val}' at row index {idx} (expected 0 or 1)")
        elif isinstance(val, str):
            s = val.strip().lower()
            if s in ("0", "benign"):
                y_true.append(0)
            elif s in ("1", "attack"):
                y_true.append(1)
            else:
                raise ValueError(f"Unknown label '{val}' at row index {idx} (expected 'benign', 'attack', 0, or 1)")
        else:
            raise ValueError(f"Unsupported label type {type(val)} with value '{val}' at row index {idx}")

    y_arr = np.array(y_true, dtype=int)
    classes = set(y_arr)
    if 0 not in classes or 1 not in classes:
        raise ValueError(
            f"Dataset must contain both benign (0) and attack (1) labels, but found classes: {sorted(list(classes))}"
        )
    return y_arr


def compute_subset_metrics(
    df_sub: pd.DataFrame,
    model: Any,
    preprocessor: Any,
    threshold: float = 0.5,
) -> Dict[str, Any]:
    """Computes overall metrics and per-scenario breakdown for a subset of the dataset."""
    if len(df_sub) == 0:
        return {"total_rows": 0, "message": "Empty subset"}

    y_true = parse_label_series(df_sub["label"])

    X_raw = df_sub[MODEL_FEATURE_NAMES]
    X_scaled = preprocessor.transform(X_raw)

    y_proba_all = model.predict_proba(X_scaled)
    # Probabilities of class 1 (attack)
    y_proba = y_proba_all[:, 1]
    y_pred = (y_proba >= threshold).astype(int)

    # Overall confusion matrix counts
    tp = int(np.sum((y_true == 1) & (y_pred == 1)))
    fp = int(np.sum((y_true == 0) & (y_pred == 1)))
    tn = int(np.sum((y_true == 0) & (y_pred == 0)))
    fn = int(np.sum((y_true == 1) & (y_pred == 0)))
    total = len(y_true)

    total_benign = int(np.sum(y_true == 0))
    total_attack = int(np.sum(y_true == 1))

    accuracy = float((tp + tn) / total) if total > 0 else 0.0
    precision = float(tp / (tp + fp)) if (tp + fp) > 0 else 0.0
    recall = float(tp / (tp + fn)) if (tp + fn) > 0 else 0.0
    f1 = float(2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    fnr = float(fn / (tp + fn)) if (tp + fn) > 0 else 0.0
    tnr = float(tn / (fp + tn)) if (fp + tn) > 0 else 0.0
    balanced_acc = float((recall + tnr) / 2.0)

    # Per-scenario breakdown
    scenarios_breakdown: Dict[str, Any] = {}
    unique_scenarios = sorted(df_sub["scenario"].unique())

    for scen in unique_scenarios:
        mask = (df_sub["scenario"] == scen).values
        s_true = y_true[mask]
        s_pred = y_pred[mask]
        s_proba = y_proba[mask]
        s_count = int(np.sum(mask))

        is_attack_scen = bool(s_true[0] == 1)
        mean_attack_prob = float(np.mean(s_proba)) if s_count > 0 else 0.0

        if not is_attack_scen:
            s_fp = int(np.sum(s_pred == 1))
            s_tn = int(np.sum(s_pred == 0))
            s_fpr = float(s_fp / s_count) if s_count > 0 else 0.0
            scenarios_breakdown[scen] = {
                "label": "benign",
                "count": s_count,
                "fp": s_fp,
                "tn": s_tn,
                "false_positive_rate": round(s_fpr, 4),
                "mean_attack_prob": round(mean_attack_prob, 4),
            }
        else:
            s_tp = int(np.sum(s_pred == 1))
            s_fn = int(np.sum(s_pred == 0))
            s_recall = float(s_tp / s_count) if s_count > 0 else 0.0
            scenarios_breakdown[scen] = {
                "label": "attack",
                "count": s_count,
                "tp": s_tp,
                "fn": s_fn,
                "recall": round(s_recall, 4),
                "mean_attack_prob": round(mean_attack_prob, 4),
            }

    return {
        "total_rows": total,
        "threshold": threshold,
        "confusion_matrix": {
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
            "matrix": [[tn, fp], [fn, tp]],
        },
        "accuracy": round(accuracy, 4),
        "balanced_accuracy": round(balanced_acc, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
        "false_negative_rate": round(fnr, 4),
        "true_negative_rate": round(tnr, 4),
        "mean_attack_prob": round(float(np.mean(y_proba)), 4) if total > 0 else 0.0,
        "per_class_rates": {
            "benign": {
                "total": total_benign,
                "correct": tn,
                "accuracy": round(tnr, 4),
                "false_positive_rate": round(fpr, 4),
            },
            "attack": {
                "total": total_attack,
                "correct": tp,
                "accuracy": round(recall, 4),
                "false_negative_rate": round(fnr, 4),
            },
        },
        "per_scenario": scenarios_breakdown,
    }


def format_metrics_table(title: str, metrics: Dict[str, Any]) -> str:
    """Formats metrics as a readable terminal ASCII table."""
    lines = []
    lines.append("\n" + "=" * 80)
    lines.append(f"BASELINE EVALUATION: {title.upper()}")
    lines.append("=" * 80)

    if metrics.get("total_rows", 0) == 0:
        lines.append("No records in this split.\n")
        return "\n".join(lines)

    cm = metrics["confusion_matrix"]
    threshold = metrics.get("threshold", 0.5)
    lines.append(f"Total Rows:     {metrics['total_rows']} (Threshold={threshold:.2f})")
    lines.append(
        f"Accuracy:       {metrics['accuracy']:.4f}  |  "
        f"Balanced Acc: {metrics['balanced_accuracy']:.4f}  |  "
        f"Precision: {metrics['precision']:.4f}  |  "
        f"Recall:    {metrics['recall']:.4f}"
    )
    lines.append(
        f"F1-Score:       {metrics['f1']:.4f}  |  "
        f"FPR: {metrics['false_positive_rate']:.4f}  |  "
        f"FNR: {metrics['false_negative_rate']:.4f}  |  "
        f"Specificity (TNR): {metrics['true_negative_rate']:.4f}"
    )
    lines.append(
        f"Per-Class Acc:  Benign={metrics['per_class_rates']['benign']['accuracy']:.4f} "
        f"({metrics['per_class_rates']['benign']['correct']}/{metrics['per_class_rates']['benign']['total']})  |  "
        f"Attack={metrics['per_class_rates']['attack']['accuracy']:.4f} "
        f"({metrics['per_class_rates']['attack']['correct']}/{metrics['per_class_rates']['attack']['total']})"
    )
    lines.append(
        f"Confusion Matrix: [TN={cm['tn']}, FP={cm['fp']}] / [FN={cm['fn']}, TP={cm['tp']}]"
    )
    lines.append("-" * 80)
    lines.append(
        f"{'Scenario':<25} {'True Label':<10} {'Count':<7} {'Key Metric':<20} {'Mean Prob':<10}"
    )
    lines.append("-" * 80)

    for scen, s in metrics.get("per_scenario", {}).items():
        if s["label"] == "benign":
            metric_str = f"FPR: {s['false_positive_rate']:.2%} ({s['fp']}/{s['count']})"
        else:
            metric_str = f"Recall: {s['recall']:.2%} ({s['tp']}/{s['count']})"
        lines.append(
            f"{scen:<25} {s['label']:<10} {s['count']:<7} {metric_str:<20} {s['mean_attack_prob']:<10.4f}"
        )

    lines.append("=" * 80 + "\n")
    return "\n".join(lines)


def evaluate_live_dataset(
    dataset_path: str = "data/live_dataset.csv",
    models_dir_path: str = "ai/models",
    output_report_path: str = "reports/baseline_live_metrics.json",
    threshold: float = 0.5,
    model_obj: Any = None,
    preprocessor_obj: Any = None,
) -> Dict[str, Any]:
    """
    Main evaluation pipeline.
    Loads dataset, evaluates test split and all data, and writes the JSON report.
    """
    data_file = Path(dataset_path)
    if not data_file.exists():
        raise FileNotFoundError(f"Live dataset file not found at {data_file}")

    df = pd.read_csv(data_file)
    logger.info(f"Loaded live dataset with {len(df)} rows from {data_file}")

    # Ensure required columns
    for col in MODEL_FEATURE_NAMES + ["label", "scenario", "split"]:
        if col not in df.columns:
            raise ValueError(f"Required column '{col}' missing from dataset {data_file}")

    # Load model and preprocessor if not passed directly (e.g. from test)
    if model_obj is None or preprocessor_obj is None:
        models_dir = Path(models_dir_path)
        model_obj, preprocessor_obj = load_model_and_preprocessor(models_dir)

    # 1. Evaluate test split
    df_test = df[df["split"] == "test"].copy()
    test_metrics = compute_subset_metrics(df_test, model_obj, preprocessor_obj, threshold=threshold)

    # 2. Evaluate all data
    all_metrics = compute_subset_metrics(df.copy(), model_obj, preprocessor_obj, threshold=threshold)

    # 3. Evaluate train split if available
    df_train = df[df["split"] == "train"].copy()
    train_metrics = compute_subset_metrics(df_train, model_obj, preprocessor_obj, threshold=threshold) if len(df_train) > 0 else None

    report = {
        "dataset_file": str(data_file),
        "total_records": len(df),
        "threshold": threshold,
        "test_records": len(df_test),
        "train_records": len(df_train),
        "test_split": test_metrics,
        "all_runs": all_metrics,
    }
    if train_metrics:
        report["train_split"] = train_metrics

    # Save report JSON
    out_path = Path(output_report_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w") as f:
        json.dump(report, f, indent=2)

    logger.info(f"Saved evaluation metrics to {out_path}")

    # Print readable tables
    print(format_metrics_table("Test Split (Held-out Run)", test_metrics))
    print(format_metrics_table("All Runs Combined", all_metrics))

    return report


def main():
    parser = argparse.ArgumentParser(
        description="Evaluate current deployed Random Forest model on live Mininet data."
    )
    parser.add_argument(
        "--dataset",
        type=str,
        default="data/live_dataset.csv",
        help="Path to data/live_dataset.csv",
    )
    parser.add_argument(
        "--models-dir",
        type=str,
        default="ai/models",
        help="Path to directory containing preprocessor.joblib and rf_intrusion_detector.joblib",
    )
    parser.add_argument(
        "--out",
        type=str,
        default="reports/baseline_live_metrics.json",
        help="Path to output metrics JSON file",
    )
    parser.add_argument(
        "--threshold",
        type=float,
        default=0.5,
        help="Decision threshold for attack classification (default: 0.5)",
    )

    args = parser.parse_args()

    try:
        evaluate_live_dataset(
            dataset_path=args.dataset,
            models_dir_path=args.models_dir,
            output_report_path=args.out,
            threshold=args.threshold,
        )
    except Exception as e:
        logger.error(f"Evaluation failed: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
