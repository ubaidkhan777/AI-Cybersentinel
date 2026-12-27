from cybersentinel import config
from cybersentinel.db.repository import Repository


def inc(repo, ts, risk=70, sev="High", rule="port_scan", dst="10.0.0.1"):
    return repo.upsert_incident(key=f"a|{dst}|{rule}", ts=ts, src_ip="a", dst_ip=dst, dst_port=22,
                                proto="TCP", risk=risk, severity=sev, p_attack=.5, anomaly=.2,
                                behavior=1.0, rule=rule, reasons=["r"], shap=[{"feature": "x"}],
                                features={"duration": 1.0})


def test_repeated_alerts_merge_into_one_incident():
    repo = Repository(":memory:")
    first = inc(repo, 100.0, risk=70)
    second = inc(repo, 110.0, risk=90, sev="Critical")     # within merge window, worse
    third = inc(repo, 120.0, risk=60)                      # within window, weaker
    assert first == second == third
    (row,) = repo.list_incidents()
    assert row["count"] == 3 and row["max_risk"] == 90 and row["severity"] == "Critical"
    assert row["last_seen"] == 120.0 and row["first_seen"] == 100.0
    assert row["reasons"] == ["r"] and row["features"] == {"duration": 1.0}


def test_new_incident_after_window_or_other_target_or_resolved():
    repo = Repository(":memory:")
    a = inc(repo, 100.0)
    assert inc(repo, 100.0 + config.INCIDENT_MERGE_WINDOW_S + 5) != a        # window expired
    assert inc(repo, 100.0, dst="10.0.0.2") != a                              # other target
    assert repo.set_status(a, "Resolved")
    assert inc(repo, 105.0) != a                                              # resolved -> new one


def test_status_filters_and_unknown_id():
    repo = Repository(":memory:")
    a, b = inc(repo, 1.0, dst="x"), inc(repo, 2.0, sev="Medium", risk=45, dst="y")
    repo.set_status(a, "Resolved")
    assert [i["id"] for i in repo.list_incidents(status="Open")] == [b]
    assert [i["id"] for i in repo.list_incidents(severity="High")] == [a]
    assert repo.get_incident(a)["resolved_at"] is not None
    assert repo.set_status(999, "Resolved") is False and repo.get_incident(999) is None


def test_flows_stats_and_trim(monkeypatch):
    monkeypatch.setattr(config, "MAX_STORED_FLOWS", 5)
    repo = Repository(":memory:")
    rows = [(1000.0 + i, "a", 1, "b", 2, "TCP", 0.1, 2, 10, .1, .1, 0, 10.0, "Low") for i in range(8)]
    rows.append((1010.0, "a", 1, "b", 2, "TCP", 0.1, 2, 10, .9, .9, 1, 70.0, "High"))
    repo.save_flows(rows)
    assert len(repo.recent_flows(100)) == 5                 # trimmed to the newest MAX_STORED_FLOWS
    s = repo.stats()
    assert s["flows_scored"] == 9 and s["recent_flow_severity"]["High"] == 1
    assert s["flows_per_minute"] and s["incidents_open"] == 0


def test_open_incident_risk_lookup():
    repo = Repository(":memory:")
    assert repo.open_incident_risk("a|10.0.0.1|port_scan", 100.0) is None
    a = inc(repo, 100.0, risk=72)
    assert repo.open_incident_risk("a|10.0.0.1|port_scan", 120.0) == 72
    assert repo.open_incident_risk("a|10.0.0.1|port_scan", 100.0 + config.INCIDENT_MERGE_WINDOW_S + 5) is None
    repo.set_status(a, "Resolved")
    assert repo.open_incident_risk("a|10.0.0.1|port_scan", 120.0) is None


def test_activity_start_and_detection_time_are_stored():
    repo = Repository(":memory:")
    kw = dict(key="a|b|port_scan", src_ip="a", dst_ip="b", dst_port=1, proto="TCP", risk=70, severity="High",
              p_attack=0, anomaly=0, behavior=1, rule="port_scan", reasons=[], shap=[], features={})
    i = repo.upsert_incident(ts=100.0, activity_start=90.0, **kw)
    assert repo.upsert_incident(ts=105.0, activity_start=88.0, **kw) == i      # merged; earlier start wins
    row = repo.get_incident(i)
    assert row["first_activity"] == 88.0 and row["detected_at"] > 1_000_000_000


def test_old_database_files_are_upgraded(tmp_path):
    import sqlite3
    path = tmp_path / "old.db"
    db = sqlite3.connect(path)
    db.executescript("""CREATE TABLE incidents (id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT, src_ip TEXT,
      dst_ip TEXT, dst_port INTEGER, proto TEXT, first_seen REAL, last_seen REAL, count INTEGER, max_risk REAL,
      severity TEXT, p_attack REAL, anomaly REAL, behavior REAL, rule TEXT, reasons TEXT, shap TEXT, features TEXT,
      status TEXT DEFAULT 'Open', resolved_at REAL);
      INSERT INTO incidents (key, src_ip, dst_ip, dst_port, proto, first_seen, last_seen, count, max_risk, severity)
      VALUES ('k','a','b',1,'TCP',1,1,1,70,'High');""")
    db.commit(); db.close()
    repo = Repository(path)                                    # must not crash and must keep the old row
    (row,) = repo.list_incidents()
    assert row["severity"] == "High" and row["first_activity"] is None
