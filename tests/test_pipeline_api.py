import joblib
import numpy as np
import pytest
from fastapi.testclient import TestClient

from cybersentinel.api.main import create_app
from cybersentinel.db.repository import Repository
from cybersentinel.flow.features import FEATURE_NAMES
from cybersentinel.flow.flow_manager import FlowManager
from cybersentinel.flow.models import ACK, RST, SYN, PacketInfo
from cybersentinel.ml import train as T
from cybersentinel.ml.inference import Detector
from cybersentinel.pipeline import DetectionPipeline
from cybersentinel.risk.explain import RFExplainer


@pytest.fixture(scope="module")
def models(tmp_path_factory):
    d = tmp_path_factory.mktemp("models")
    rng = np.random.default_rng(1)
    X = np.abs(rng.normal(5, 1, (800, len(FEATURE_NAMES)))).astype(np.float32)
    y = (rng.random(800) < 0.3).astype(int)
    X[y == 1] += 8
    joblib.dump({"model": T.train_random_forest(X, y), "feature_order": FEATURE_NAMES}, d / "random_forest.joblib")
    joblib.dump(T.train_isolation_forest(X[y == 0]), d / "isolation_forest.joblib")
    return d


def scan_records():
    fm = FlowManager()
    for k, port in enumerate(range(1, 61)):
        ts = 1000.0 + 0.01 * k
        fm.add_packet(PacketInfo(ts, "10.0.0.50", "10.0.0.20", 40000 + k, port, "TCP", 0, SYN))
        fm.add_packet(PacketInfo(ts + .001, "10.0.0.20", "10.0.0.50", port, 40000 + k, "TCP", 0, RST | ACK))
    fm.flush_all()
    recs = []
    while not fm.completed.empty():
        recs.append(fm.completed.get_nowait())
    return sorted(recs, key=lambda r: r["end_ts"])


def test_scan_becomes_one_high_incident(models):
    pipe = DetectionPipeline(Detector(models), Repository(":memory:"), capture=False)
    results = pipe.process(scan_records())
    assert len(results) == 60
    incidents = pipe.repo.list_incidents()
    scan = [i for i in incidents if i["rule"] == "port_scan"]
    assert len(scan) == 1                                   # dozens of alerts merged into one incident
    inc = scan[0]
    assert inc["severity"] in ("High", "Critical") and inc["count"] >= 30
    assert inc["src_ip"] == "10.0.0.50" and inc["dst_ip"] == "10.0.0.20"
    assert any("Port scan" in r for r in inc["reasons"])
    assert pipe.repo.stats()["flows_scored"] == 60


def test_explainer_returns_top_features(models):
    pytest.importorskip("shap")
    rf = joblib.load(models / "random_forest.joblib")["model"]
    out = RFExplainer(rf).explain(np.full(len(FEATURE_NAMES), 13.0))
    assert 1 <= len(out) <= 4 and set(out[0]) == {"feature", "value", "shap"}
    assert abs(out[0]["shap"]) >= abs(out[-1]["shap"])


def test_api_endpoints(models):
    pipe = DetectionPipeline(Detector(models), Repository(":memory:"), capture=False)
    pipe.process(scan_records())
    with TestClient(create_app(pipe, start_pipeline=False)) as c:
        assert c.get("/health").json()["status"] == "ok"
        stats = c.get("/stats").json()
        assert stats["flows_scored"] == 60 and stats["incidents_open"] >= 1
        rows = c.get("/incidents", params={"status": "Open"}).json()
        iid = rows[0]["id"]
        assert c.get(f"/incidents/{iid}").json()["status"] == "Open"
        done = c.post(f"/incidents/{iid}/status", json={"status": "Resolved"}).json()
        assert done["status"] == "Resolved" and done["resolved_at"]
        assert c.post("/incidents/9999/status", json={"status": "Resolved"}).status_code == 404
        assert c.post(f"/incidents/{iid}/status", json={"status": "Bogus"}).status_code == 422
        assert len(c.get("/flows/recent", params={"limit": 10}).json()) == 10
        assert c.get("/incidents", params={"severity": "Nope"}).status_code == 422


def test_shap_not_recomputed_for_every_flow_of_one_incident(models):
    pipe = DetectionPipeline(Detector(models), Repository(":memory:"), capture=False)
    calls = []
    real = pipe.explainer.explain
    pipe.explainer.explain = lambda x, top=4: (calls.append(1), real(x, top))[1]
    results = pipe.process(scan_records())
    flagged = [r for r in results if r["incident_id"] is not None]
    assert len(flagged) >= 30
    assert 1 <= len(calls) <= 5, f"SHAP ran {len(calls)} times for {len(flagged)} flows of one incident"
    (inc,) = [i for i in pipe.repo.list_incidents() if i["rule"] == "port_scan"]
    assert inc["count"] == len(flagged) and inc["reasons"]


def test_time_to_alert_is_measured(models):
    import time
    base = time.time() - 30                                    # a scan that began 30 s ago
    fm = FlowManager()
    for k, port in enumerate(range(1, 61)):
        ts = base + 0.01 * k
        fm.add_packet(PacketInfo(ts, "10.0.0.50", "10.0.0.20", 40000 + k, port, "TCP", 0, SYN))
    fm.flush_all()
    recs = []
    while not fm.completed.empty():
        recs.append(fm.completed.get_nowait())
    recs.sort(key=lambda r: r["end_ts"])
    pipe = DetectionPipeline(Detector(models), Repository(":memory:"), capture=False)
    pipe.process(recs)
    (inc,) = [i for i in pipe.repo.list_incidents() if i["rule"] == "port_scan"]
    assert abs(inc["first_activity"] - base) < 0.5
    assert 29 <= inc["detected_at"] - inc["first_activity"] <= 45
