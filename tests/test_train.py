import joblib
import numpy as np
import pandas as pd

from cybersentinel.flow.features import FEATURE_NAMES
from cybersentinel.ml import train as T
from cybersentinel.ml.inference import Detector


def fake_df(n_per_group=100):
    rows = []
    for session in ("Mon", "Tue"):
        for label in ("BENIGN", "DoS"):
            for i in range(n_per_group):
                rows.append({"session": session, "label": label, "row_order": i,
                             "is_attack": int(label != "BENIGN")})
    return pd.DataFrame(rows)


def test_chrono_split_per_group_ordered_and_sized():
    df = fake_df(100).sample(frac=1, random_state=0)          # shuffled input
    split = T.chrono_split(df)
    for _, g in df.assign(split=split).groupby(["session", "label"]):
        tr, ga, te = (g[g.split == s] for s in ("train", "gap", "test"))
        assert (len(tr), len(ga), len(te)) == (70, 2, 28)
        assert tr.row_order.max() < ga.row_order.min() <= ga.row_order.max() < te.row_order.min()


def test_binary_metrics_and_per_label():
    y = np.array([0, 0, 0, 0, 1, 1, 1, 1])
    pred = np.array([0, 0, 0, 1, 1, 1, 1, 0])
    score = np.array([.1, .2, .1, .7, .9, .8, .9, .4])
    m = T.binary_metrics(y, pred, score)
    assert m["confusion_matrix"] == {"tn": 3, "fp": 1, "fn": 1, "tp": 3}
    assert m["precision"] == 0.75 and m["recall"] == 0.75 and m["false_positive_rate"] == 0.25
    rows = {r["label"]: r for r in T.per_label(np.array(["B"] * 4 + ["A"] * 4), pred)}
    assert rows["A"]["flagged"] == 3 and rows["B"]["flagged"] == 1


def test_normalize_anomaly_is_clipped_0_to_1():
    b = {"lo": 0.4, "hi": 0.6}
    out = T.normalize_anomaly(b, np.array([0.0, 0.4, 0.5, 0.6, 9.0]))
    assert out.tolist() == [0.0, 0.0, 0.5, 1.0, 1.0] or np.allclose(out, [0, 0, .5, 1, 1])


def test_detector_scores_records_end_to_end(tmp_path):
    rng = np.random.default_rng(0)
    n = 600
    X = np.abs(rng.normal(5, 1, (n, len(FEATURE_NAMES)))).astype(np.float32)
    y = (rng.random(n) < 0.3).astype(int)
    X[y == 1] += 8                                              # attacks are clearly different
    rf = T.train_random_forest(X, y)
    iso = T.train_isolation_forest(X[y == 0])
    joblib.dump({"model": rf, "feature_order": FEATURE_NAMES}, tmp_path / "random_forest.joblib")
    joblib.dump(iso, tmp_path / "isolation_forest.joblib")

    det = Detector(tmp_path)
    benign = dict(zip(FEATURE_NAMES, X[y == 0][0]))
    attack = dict(zip(FEATURE_NAMES, X[y == 1][0]))
    sb, sa = det.score([benign, attack])
    assert sb["p_attack"] < 0.5 < sa["p_attack"]
    assert 0 <= sb["anomaly"] <= 1 and sa["anomaly"] >= sb["anomaly"]
    assert det.score([]) == []
