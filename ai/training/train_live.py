"""
Train the live intrusion detector on traffic collected from the Mininet network.

Input:  data/live_dataset.csv  (built by ai/training/build_live_dataset.py)
Output: ai/models/preprocessor.joblib, ai/models/rf_intrusion_detector.joblib,
        ai/models/model_metadata.json  (the files the controller loads)
        reports/live_training_report.json

Why this exists: the InSDN-trained model does not transfer to this network
(ROC-AUC 0.42 on a held-out live run: it scores benign nc as attack and floods
as normal). This trainer learns from the network the system actually runs on,
and is evaluated on a held-out RUN, never on rows from the runs it trained on.

Weighting: every FLOW counts once (rows carry sample_weight = 1/snapshots), and
the two classes carry equal total weight, so a 30-second flood with thousands
of rows cannot drown out a handful of benign connections.

Usage:
    python -m ai.training.train_live
    python -m ai.training.train_live --dataset data/live_dataset.csv --no-backup
"""
from __future__ import annotations

import argparse
import json
import logging
import shutil
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score

from ai.training.preprocessor import IntrusionPreprocessor
from sdn.features.schema import HOST_FEATURES, INSDN_FEATURES, LIVE_FEATURES, load_model_feature_names

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
logger = logging.getLogger("train_live")

ROOT = Path(__file__).resolve().parent.parent.parent
MODEL_FILES = ("preprocessor.joblib", "rf_intrusion_detector.joblib", "model_metadata.json")


def pick_features(df: pd.DataFrame) -> list:
    """All 10 live features if the dataset has the per-source columns with data,
    otherwise the 7 per-flow features (datasets collected before they existed)."""
    has_host = all(c in df.columns for c in HOST_FEATURES) and df[HOST_FEATURES].abs().sum().sum() > 0
    if has_host:
        return list(LIVE_FEATURES)
    logger.warning(
        "Dataset has no per-source features (collected with an older controller). "
        "Training on the 7 per-flow features only; re-collect to get all features."
    )
    return list(INSDN_FEATURES)


def training_weights(df: pd.DataFrame) -> np.ndarray:
    """Per-flow weight, rescaled so both classes have the same total weight and,
    inside each class, every scenario has the same total weight. Without the
    scenario step a flood with ~1,200 flows per run drowns out a port scan with
    ~80, and the model learns the scan only weakly."""
    w = df["sample_weight"].to_numpy(dtype=float) if "sample_weight" in df.columns else np.ones(len(df))
    y = df["label"].to_numpy()
    groups = df["scenario"].to_numpy() if "scenario" in df.columns else np.zeros(len(df))
    out = np.zeros(len(df), dtype=float)
    for cls in (0, 1):
        in_cls = y == cls
        scenarios = pd.unique(groups[in_cls])
        for sc in scenarios:
            m = in_cls & (groups == sc)
            total = w[m].sum()
            if total > 0:
                out[m] = w[m] / (total * len(scenarios))
    return out * (len(df) / 2.0)


def evaluate(df: pd.DataFrame, prob: np.ndarray, threshold: float = 0.5) -> dict:
    """Flow-weighted metrics plus a per-scenario table."""
    y = df["label"].to_numpy()
    w = df["sample_weight"].to_numpy(dtype=float) if "sample_weight" in df.columns else np.ones(len(df))
    pred = (prob >= threshold).astype(int)
    metrics = {
        "rows": int(len(df)),
        "flows": float(w.sum()),
        "roc_auc": float(roc_auc_score(y, prob, sample_weight=w)) if len(set(y)) == 2 else None,
        "precision": float(precision_score(y, pred, sample_weight=w, zero_division=0)),
        "recall": float(recall_score(y, pred, sample_weight=w, zero_division=0)),
        "f1": float(f1_score(y, pred, sample_weight=w, zero_division=0)),
        "confusion_matrix_flows": confusion_matrix(y, pred, sample_weight=w, labels=[0, 1]).round(1).tolist(),
    }
    per = []
    tmp = df.assign(_p=prob, _w=w, _hit=(pred == y).astype(float))
    for scen, g in tmp.groupby("scenario"):
        per.append({
            "scenario": scen,
            "label": "attack" if g["label"].iloc[0] == 1 else "benign",
            "flows": round(float(g["_w"].sum()), 1),
            "median_p_attack": round(float(g["_p"].median()), 3),
            "correct_share": round(float((g["_hit"] * g["_w"]).sum() / g["_w"].sum()), 3),
        })
    metrics["per_scenario"] = per
    return metrics


def print_table(title: str, per: list) -> None:
    logger.info(title)
    logger.info(f"{'scenario':34s} {'truth':7s} {'flows':>8s} {'median P(attack)':>17s} {'correct':>8s}")
    for r in per:
        logger.info(f"{r['scenario']:34s} {r['label']:7s} {r['flows']:8.1f} {r['median_p_attack']:17.3f} {r['correct_share']:8.1%}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dataset", default=str(ROOT / "data" / "live_dataset.csv"))
    ap.add_argument("--models-dir", default=str(ROOT / "ai" / "models"))
    ap.add_argument("--report", default=str(ROOT / "reports" / "live_training_report.json"))
    ap.add_argument("--no-backup", action="store_true", help="Do not copy the current model to ai/models/previous/ first")
    args = ap.parse_args()

    df = pd.read_csv(args.dataset)
    for col in ("label", "split", "scenario"):
        if col not in df.columns:
            raise SystemExit(f"{args.dataset} has no '{col}' column; rebuild it with ai.training.build_live_dataset")
    train, test = df[df["split"] == "train"], df[df["split"] == "test"]
    if train.empty or test.empty or train["label"].nunique() < 2:
        raise SystemExit("Need a train split with both classes and a non-empty test split (at least 2 runs).")

    features = pick_features(df)
    logger.info(f"Features ({len(features)}): {features}")
    logger.info(f"Train: {len(train)} rows / {train.get('sample_weight', pd.Series(1, index=train.index)).sum():.0f} flows "
                f"| Test: {len(test)} rows / {test.get('sample_weight', pd.Series(1, index=test.index)).sum():.0f} flows")

    models_dir = Path(args.models_dir)

    # Score the held-out run with the model currently installed, for comparison.
    baseline = None
    try:
        old_feats = load_model_feature_names(models_dir)
        if all(f in test.columns for f in old_feats):
            old_pre = joblib.load(models_dir / "preprocessor.joblib")
            old_rf = joblib.load(models_dir / "rf_intrusion_detector.joblib")
            old_prob = old_rf.predict_proba(old_pre.transform(test[old_feats]))[:, 1]
            baseline = evaluate(test, old_prob)
            baseline["features"] = old_feats
    except Exception as e:  # no previous model, or unreadable
        logger.info(f"No comparison with the previous model ({e})")

    pre = IntrusionPreprocessor()
    X_train = pre.fit_transform(train[features])
    rf = RandomForestClassifier(
        n_estimators=200, max_depth=12, min_samples_leaf=2, random_state=42, n_jobs=-1,
    )
    rf.fit(X_train, train["label"], sample_weight=training_weights(train))

    prob = rf.predict_proba(pre.transform(test[features]))[:, 1]
    result = evaluate(test, prob)

    if baseline:
        print_table(f"PREVIOUS model on held-out run: ROC-AUC {baseline['roc_auc']:.3f}", baseline["per_scenario"])
    print_table(f"NEW live model on held-out run: ROC-AUC {result['roc_auc']:.3f} "
                f"precision {result['precision']:.3f} recall {result['recall']:.3f}", result["per_scenario"])

    importances = dict(sorted(zip(features, rf.feature_importances_.round(4).tolist()), key=lambda kv: -kv[1]))
    logger.info(f"Feature importances: {importances}")

    # Back up whatever is installed now, then install the new model.
    if not args.no_backup and (models_dir / "rf_intrusion_detector.joblib").exists():
        backup = models_dir / "previous"
        backup.mkdir(parents=True, exist_ok=True)
        for name in MODEL_FILES:
            if (models_dir / name).exists():
                shutil.copy2(models_dir / name, backup / name)
        logger.info(f"Previous model copied to {backup}")

    models_dir.mkdir(parents=True, exist_ok=True)
    pre.save(str(models_dir / "preprocessor.joblib"))
    joblib.dump(rf, models_dir / "rf_intrusion_detector.joblib")
    metadata = {
        "source": "live",
        "model_type": "random_forest",
        "trained_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "dataset": str(Path(args.dataset)),
        "features": features,
        "train_runs": sorted(map(str, train["run_id"].unique())),
        "test_runs": sorted(map(str, test["run_id"].unique())),
        "metrics": {"held_out_run": {k: v for k, v in result.items() if k != "per_scenario"}},
        "feature_importances": importances,
    }
    with open(models_dir / "model_metadata.json", "w") as f:
        json.dump(metadata, f, indent=4)

    report = Path(args.report)
    report.parent.mkdir(parents=True, exist_ok=True)
    with open(report, "w") as f:
        json.dump({"metadata": metadata, "new_model": result, "previous_model": baseline}, f, indent=2)
    logger.info(f"Saved live model to {models_dir} and report to {report}")


if __name__ == "__main__":
    main()
