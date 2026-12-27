"""Phase 4: train and evaluate the Random Forest and the Isolation Forest.

SPLIT (why it looks like this): CICIDS2017 attacks happen in bursts inside one day,
so "first 70% of the day = train" would put whole attack types on one side only.
Instead, inside each (session, label) group, rows are kept in their original time
order: the first 70% go to train, a 2% gap is dropped, the last 28% go to test.
Caveat: test attacks come from the same attack campaigns as training, so scores are
optimistic vs. brand-new attacks. The Isolation Forest (trained on benign only) and the
live lab tests are the harder checks.
"""
from __future__ import annotations

import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (average_precision_score, confusion_matrix,
                             roc_auc_score)

from cybersentinel.flow.features import FEATURE_NAMES

SEED = 42
TRAIN_FRAC, EMBARGO = 0.70, 0.02


def load(parquet: Path) -> pd.DataFrame:
    df = pd.read_parquet(parquet)
    df["label"] = df["label"].astype(str)
    df["session"] = df["session"].astype(str)
    return df


def chrono_split(df: pd.DataFrame) -> pd.Series:
    """Return a Series of 'train' / 'gap' / 'test' aligned with df.index."""
    order = df.sort_values(["session", "label", "row_order"])
    g = order.groupby(["session", "label"], sort=False)
    pos = g.cumcount() / g["row_order"].transform("size")
    split = np.where(pos < TRAIN_FRAC, "train",
                     np.where(pos < TRAIN_FRAC + EMBARGO, "gap", "test"))
    return pd.Series(split, index=order.index).reindex(df.index)


def log1p_features(x: np.ndarray) -> np.ndarray:
    """Isolation Forest picks split points uniformly between min and max, so heavy-tailed
    features must be compressed first. (Random Forest does not need this.)"""
    return np.log1p(np.clip(x, 0, None))


# ---------------------------------------------------------------- metrics
def binary_metrics(y_true: np.ndarray, y_pred: np.ndarray, score: np.ndarray) -> dict:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return {
        "accuracy": float((tp + tn) / len(y_true)),
        "precision": float(precision),
        "recall": float(recall),
        "f1": float(2 * precision * recall / (precision + recall)) if precision + recall else 0.0,
        "false_positive_rate": float(fp / (fp + tn)) if fp + tn else 0.0,
        "roc_auc": float(roc_auc_score(y_true, score)),
        "pr_auc": float(average_precision_score(y_true, score)),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }


def per_label(labels: np.ndarray, y_pred: np.ndarray) -> list[dict]:
    rows = []
    for lab in sorted(set(labels)):
        m = labels == lab
        flagged = int(y_pred[m].sum())
        rows.append({"label": lab, "n_test": int(m.sum()), "flagged": flagged,
                     "rate": float(flagged / m.sum())})   # recall for attacks, FPR for BENIGN
    return rows


# ---------------------------------------------------------------- models
def train_random_forest(X, y) -> RandomForestClassifier:
    rf = RandomForestClassifier(
        n_estimators=100, max_depth=18, min_samples_leaf=3, max_samples=0.3,
        class_weight="balanced_subsample", n_jobs=-1, random_state=SEED)
    return rf.fit(X, y)


def train_isolation_forest(X_benign: np.ndarray, sample: int = 300_000) -> dict:
    rng = np.random.default_rng(SEED)
    if len(X_benign) > sample:
        X_benign = X_benign[rng.choice(len(X_benign), sample, replace=False)]
    Xl = log1p_features(X_benign)
    iso = IsolationForest(n_estimators=200, max_samples=512, n_jobs=-1,
                          random_state=SEED).fit(Xl)
    raw = -iso.score_samples(Xl)                 # higher = more anomalous
    lo, hi = float(np.median(raw)), float(np.percentile(raw, 99.9))
    return {"model": iso, "lo": lo, "hi": hi,
            "threshold_raw": float(np.percentile(raw, 99.0)),   # ~1% of benign train flagged
            "feature_order": FEATURE_NAMES}


def anomaly_raw(bundle: dict, X: np.ndarray) -> np.ndarray:
    return -bundle["model"].score_samples(log1p_features(X))


def normalize_anomaly(bundle: dict, raw: np.ndarray) -> np.ndarray:
    """0 = typical benign, 1 = as odd as the 99.9th-percentile benign flow (clipped)."""
    return np.clip((raw - bundle["lo"]) / max(bundle["hi"] - bundle["lo"], 1e-9), 0.0, 1.0)


# ---------------------------------------------------------------- pipeline
def run(parquet: Path, model_dir: Path, with_xgb: bool = True) -> dict:
    df = load(parquet)
    split = chrono_split(df)
    train, test = df[split == "train"], df[split == "test"]
    Xtr, ytr = train[FEATURE_NAMES].to_numpy(np.float32), train["is_attack"].to_numpy()
    Xte, yte = test[FEATURE_NAMES].to_numpy(np.float32), test["is_attack"].to_numpy()
    lab_te = test["label"].to_numpy()
    print(f"train {len(train):,} (attack {int(ytr.sum()):,}) | test {len(test):,} "
          f"(attack {int(yte.sum()):,}) | gap {int((split == 'gap').sum()):,}")

    report: dict = {"feature_order": FEATURE_NAMES,
                    "split": {"train_rows": int(len(train)), "test_rows": int(len(test)),
                              "train_frac": TRAIN_FRAC, "embargo": EMBARGO}}
    model_dir.mkdir(parents=True, exist_ok=True)

    print("Training Random Forest ...")
    rf = train_random_forest(Xtr, ytr)
    p = rf.predict_proba(Xte)[:, 1]
    pred = (p >= 0.5).astype(int)
    report["random_forest"] = {**binary_metrics(yte, pred, p),
                               "threshold": 0.5, "per_label": per_label(lab_te, pred),
                               "feature_importance": dict(sorted(
                                   zip(FEATURE_NAMES, map(float, rf.feature_importances_)),
                                   key=lambda kv: -kv[1]))}
    joblib.dump({"model": rf, "feature_order": FEATURE_NAMES},
                model_dir / "random_forest.joblib", compress=3)

    print("Training Isolation Forest (benign only) ...")
    iso = train_isolation_forest(Xtr[ytr == 0])
    raw = anomaly_raw(iso, Xte)
    pred_if = (raw >= iso["threshold_raw"]).astype(int)
    report["isolation_forest"] = {**binary_metrics(yte, pred_if, raw),
                                  "operating_point": "threshold = 99th percentile of benign train scores",
                                  "per_label": per_label(lab_te, pred_if)}
    joblib.dump(iso, model_dir / "isolation_forest.joblib", compress=3)

    if with_xgb:
        print("Training XGBoost (comparison only) ...")
        from xgboost import XGBClassifier
        xgb = XGBClassifier(n_estimators=200, max_depth=8, learning_rate=0.1,
                            tree_method="hist", n_jobs=-1, random_state=SEED,
                            scale_pos_weight=float((ytr == 0).sum() / max((ytr == 1).sum(), 1)))
        xgb.fit(Xtr, ytr)
        px = xgb.predict_proba(Xte)[:, 1]
        report["xgboost_comparison"] = binary_metrics(yte, (px >= 0.5).astype(int), px)

    (model_dir / "feature_order.json").write_text(json.dumps(FEATURE_NAMES, indent=2))
    (model_dir / "metrics.json").write_text(json.dumps(report, indent=2))
    return report
