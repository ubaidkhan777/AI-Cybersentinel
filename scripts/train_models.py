r"""Phase 4: train + evaluate Random Forest, Isolation Forest (and XGBoost for comparison).

    python scripts\train_models.py
    python scripts\train_models.py --skip-xgb
"""
import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from cybersentinel.ml.train import run  # noqa: E402


def show(name: str, m: dict) -> None:
    c = m["confusion_matrix"]
    print(f"\n=== {name} ===")
    print(f"accuracy {m['accuracy']:.4f} | precision {m['precision']:.4f} | recall {m['recall']:.4f} | "
          f"F1 {m['f1']:.4f} | FPR {m['false_positive_rate']:.4f} | ROC-AUC {m['roc_auc']:.4f}")
    print(f"confusion matrix  TN={c['tn']:,}  FP={c['fp']:,}  FN={c['fn']:,}  TP={c['tp']:,}")
    if "per_label" in m:
        print(f"{'label':<30}{'test flows':>11}{'flagged':>10}{'rate':>8}   (rate = recall; for BENIGN = false-positive rate)")
        for r in m["per_label"]:
            print(f"{r['label']:<30}{r['n_test']:>11,}{r['flagged']:>10,}{r['rate']:>8.3f}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", type=Path, default=ROOT / "data" / "processed" / "cicids2017_14f.parquet")
    ap.add_argument("--models", type=Path, default=ROOT / "models")
    ap.add_argument("--skip-xgb", action="store_true")
    args = ap.parse_args()

    rep = run(args.data, args.models, with_xgb=not args.skip_xgb)
    show("Random Forest (threshold 0.5)", rep["random_forest"])
    print("\nTop features:", ", ".join(f"{k} {v:.3f}" for k, v in list(rep["random_forest"]["feature_importance"].items())[:6]))
    show("Isolation Forest (benign-only; 1% FPR operating point)", rep["isolation_forest"])
    if "xgboost_comparison" in rep:
        show("XGBoost (comparison)", rep["xgboost_comparison"])
    print(f"\nSaved models + metrics.json in {args.models}")


if __name__ == "__main__":
    main()
