import time
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from cybersentinel.dashboard import client, report

APP = str(Path(__file__).resolve().parents[1] / "src" / "cybersentinel" / "dashboard" / "app.py")
NOW = time.time()
INC = {"id": 1, "key": "k", "src_ip": "203.0.113.99", "dst_ip": "192.168.1.20", "dst_port": 80, "proto": "TCP",
       "first_seen": NOW - 60, "last_seen": NOW - 30, "count": 40, "max_risk": 65.0, "severity": "High",
       "p_attack": 0.02, "anomaly": 0.1, "behavior": 1.0, "rule": "port_scan", "status": "Open", "resolved_at": None,
       "reasons": ["Port scan: 25 distinct ports probed on 192.168.1.20 within 30s", "fwd_packets = 1 raised the attack probability (+0.05)"],
       "shap": [{"feature": "fwd_packets", "value": 1.0, "shap": 0.05}, {"feature": "bwd_bytes", "value": 0.0, "shap": -0.02}],
       "features": {"duration": 0.001, "fwd_packets": 1.0}}
INC2 = {**INC, "id": 2, "rule": None, "severity": "Medium", "max_risk": 52.0, "status": "Resolved", "resolved_at": NOW}
STATS = {"flows_scored": 1234, "incidents_open": 1, "incidents_resolved": 1,
         "open_by_severity": {"Low": 0, "Medium": 0, "High": 1, "Critical": 0},
         "recent_flow_severity": {"Low": 1200, "Medium": 30, "High": 4, "Critical": 0},
         "flows_per_minute": [{"minute": int(NOW // 60 * 60) - 60, "flows": 100, "flagged": 5},
                              {"minute": int(NOW // 60 * 60), "flows": 120, "flagged": None}],
         "pipeline": {}}
FLOWS = [{"id": i, "ts": NOW - i, "src_ip": "192.168.1.5", "src_port": 5000 + i, "dst_ip": "1.1.1.1", "dst_port": 443,
          "proto": "TCP", "duration": 1.0, "packets": 10, "bytes": 1000, "p_attack": 0.1, "anomaly": 0.2,
          "behavior": 0.0, "risk": 12.0, "severity": "Low"} for i in range(5)]
M = lambda tn, fp, fn, tp, f1: {"accuracy": .99, "precision": .99, "recall": .94, "f1": f1, "false_positive_rate": .0015,  # noqa: E731
                                "roc_auc": .999, "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
                                "per_label": [{"label": "BENIGN", "n_test": 10, "flagged": 0, "rate": 0.0},
                                              {"label": "DDoS", "n_test": 10, "flagged": 9, "rate": 0.9}]}
METRICS = {"split": {"train_frac": .7, "embargo": .02, "train_rows": 100, "test_rows": 50},
           "random_forest": {**M(90, 1, 2, 7, .96), "feature_importance": {"duration": .6, "fwd_packets": .4}},
           "isolation_forest": M(90, 1, 8, 1, .1), "xgboost_comparison": M(90, 1, 1, 8, .97)}


def fake_get(path, **params):
    if path == "/health":
        return {"status": "ok", "capture_running": True, "interface": "Wi-Fi", "capture_error": None}
    if path == "/stats":
        return STATS
    if path == "/flows/recent":
        return FLOWS
    if path == "/incidents":
        rows = [INC, INC2]
        return [r for r in rows if not params.get("status") or r["status"] == params["status"]]
    if path.startswith("/incidents/"):
        return INC
    if path == "/model/metrics":
        return METRICS
    raise AssertionError(path)


@pytest.fixture
def app(monkeypatch):
    monkeypatch.setattr(client, "get", fake_get)
    monkeypatch.setattr(client, "set_status", lambda i, s: {**INC, "status": s})
    return AppTest.from_file(APP, default_timeout=30)


@pytest.mark.parametrize("page", ["Overview", "Live Monitor", "Threats", "AI Analysis", "Incidents", "Reports"])
def test_every_page_renders_without_errors(app, page):
    app.run()
    app.sidebar.radio[0].set_value(page).run()
    assert not app.exception, [e.value for e in app.exception]
    assert app.title[0].value == page


def test_incident_resolve_button(app):
    app.run()
    app.sidebar.radio[0].set_value("Incidents").run()
    assert any(b.label == "Mark as resolved" for b in app.button)
    next(b for b in app.button if b.label == "Mark as resolved").click().run()
    assert not app.exception


def test_api_down_shows_helpful_error(monkeypatch):
    def down(path, **kw):
        raise client.ApiError("Cannot reach the API")
    monkeypatch.setattr(client, "get", down)
    at = AppTest.from_file(APP, default_timeout=30).run()
    assert at.error and "run_api.py" in at.error[0].value


def test_report_exports():
    csv_text = report.incidents_csv([INC, INC2])
    lines = csv_text.strip().splitlines()
    assert lines[0].startswith("id,first_seen") and "seconds_to_alert" in lines[0]
    assert len(lines) == 3 and "port_scan" in lines[1] and "ml-model" in lines[2]
    html = report.build_html_report(STATS, [INC], METRICS)
    assert "Random Forest" in html and "203.0.113.99" in html and "<script" not in html
    evil = {**INC, "reasons": ["<script>alert(1)</script>"], "src_ip": "<b>x</b>"}
    assert "<script>alert" not in report.build_html_report(STATS, [evil], None)
    assert "Metrics not available" in report.build_html_report(STATS, [], None)


def test_target_label_and_alert_delay_helpers():
    ns = {}
    src = open(APP, encoding="utf-8").read()
    start, end = src.index("def target("), src.index("def sev_style")
    exec(src[start:end], ns)
    assert ns["target"]({"rule": "port_scan", "dst_ip": "1.2.3.4", "dst_port": 80}) == "1.2.3.4 (many ports)"
    assert ns["target"]({"rule": None, "dst_ip": "1.2.3.4", "dst_port": 443}) == "1.2.3.4:443"
    assert ns["alert_delay"]({"first_activity": 100.0, "detected_at": 123.4}) == pytest.approx(23.4)
    assert ns["alert_delay"]({"first_activity": None, "detected_at": 5}) is None
    assert ns["alert_delay"]({"first_activity": 1.0, "detected_at": 99999.0}) is None
