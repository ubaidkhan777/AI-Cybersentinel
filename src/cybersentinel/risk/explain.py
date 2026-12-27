"""SHAP explanation for the Random Forest: which features pushed a flow toward 'attack'."""
from __future__ import annotations

import numpy as np

from cybersentinel.flow.features import FEATURE_NAMES


class RFExplainer:
    def __init__(self, rf):
        self._rf = rf
        self._explainer = None
        self.error: str | None = None

    def explain(self, x: np.ndarray, top: int = 4) -> list[dict]:
        """x: the 14 feature values. Returns top features by |SHAP|; positive = toward attack."""
        try:
            if self._explainer is None:
                import shap
                self._explainer = shap.TreeExplainer(self._rf)
            sv = self._explainer.shap_values(np.asarray(x, dtype=np.float32).reshape(1, -1),
                                             check_additivity=False)
            if isinstance(sv, list):
                vals = np.asarray(sv[1])[0]
            else:
                arr = np.asarray(sv)
                vals = arr[0, :, 1] if arr.ndim == 3 else arr[0]
            order = np.argsort(-np.abs(vals))[:top]
            return [{"feature": FEATURE_NAMES[i], "value": float(x[i]), "shap": float(vals[i])}
                    for i in order]
        except Exception as exc:                                  # explanations are optional
            self.error = f"{type(exc).__name__}: {exc}"
            return []
