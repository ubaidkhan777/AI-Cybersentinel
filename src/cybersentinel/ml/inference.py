"""Score flow records with the saved models (used live by Phase 5/6)."""
from __future__ import annotations

import warnings
from pathlib import Path

import joblib
import numpy as np

from cybersentinel import config
from cybersentinel.flow.features import FEATURE_NAMES
from cybersentinel.ml.train import anomaly_raw, normalize_anomaly

# On some Python/sklearn combinations (seen on 3.14) every prediction made from the pipeline's
# background thread prints this message. It only concerns how sklearn passes its settings between
# threads and does not change any result, so it is silenced here.
warnings.filterwarnings("ignore", message=r".*sklearn\.utils\.parallel\.delayed.*", category=UserWarning)


class Detector:
    def __init__(self, model_dir: Path = config.MODEL_DIR):
        rf = joblib.load(Path(model_dir) / "random_forest.joblib")
        self.iso = joblib.load(Path(model_dir) / "isolation_forest.joblib")
        if rf["feature_order"] != FEATURE_NAMES or self.iso["feature_order"] != FEATURE_NAMES:
            raise RuntimeError("Saved models use a different feature order; retrain them.")
        self.rf = rf["model"]
        # Live batches are tiny: one thread is faster than spinning up a thread pool per call.
        self.rf.n_jobs = 1
        self.iso["model"].n_jobs = 1

    def score(self, records: list[dict]) -> list[dict]:
        """Return [{'p_attack': 0-1, 'anomaly': 0-1, 'anomaly_raw': float}] per flow."""
        if not records:
            return []
        X = np.array([[float(r[f]) for f in FEATURE_NAMES] for r in records], dtype=np.float32)
        p = self.rf.predict_proba(X)[:, 1]
        raw = anomaly_raw(self.iso, X)
        a = normalize_anomaly(self.iso, raw)
        return [{"p_attack": float(pi), "anomaly": float(ai), "anomaly_raw": float(ri)}
                for pi, ai, ri in zip(p, a, raw)]
