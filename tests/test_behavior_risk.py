from cybersentinel import config
from cybersentinel.risk.behavior import BehaviorResult, BehaviorTracker
from cybersentinel.risk.risk_engine import compute_risk, severity_for


def rec(src="10.0.0.9", dst="10.0.0.1", dport=22, t=0.0, pkts=2, nbytes=0):
    return {"src_ip": src, "dst_ip": dst, "dst_port": dport, "end_ts": t,
            "fwd_packets": 1, "bwd_packets": pkts - 1, "fwd_bytes": nbytes, "bwd_bytes": 0}


def test_port_scan_ramps_up_with_distinct_ports():
    tr = BehaviorTracker()
    scores = [tr.update(rec(dport=p, t=p * 0.1)) for p in range(1, 41)]
    assert scores[4].score == 0.0                      # 5 ports: not yet
    assert scores[9].rule == "port_scan" and 0.29 < scores[9].score < 0.35   # 10 ports: starts at 0.3
    assert scores[-1].score == 1.0 and "40 distinct ports" in scores[-1].detail


def test_normal_browsing_does_not_trigger():
    tr = BehaviorTracker()
    for i in range(60):                                 # many hosts but real, larger flows
        r = tr.update(rec(dst=f"34.0.0.{i}", dport=443, t=i * 0.2, pkts=30, nbytes=5000))
    assert r.score == 0.0
    for i in range(20):                                 # DNS: one host, one port
        r = tr.update(rec(dst="192.168.1.1", dport=53, t=20 + i * 0.1))
    assert r.score == 0.0


def test_window_forgets_old_probes():
    tr = BehaviorTracker(window=30)
    for p in range(1, 21):
        tr.update(rec(dport=p, t=float(p)))
    late = tr.update(rec(dport=99, t=500.0))             # 8 minutes later: old probes expired
    assert late.score == 0.0


def test_host_sweep_and_flood():
    tr = BehaviorTracker()
    for i in range(100):
        r = tr.update(rec(dst=f"10.1.0.{i}", dport=445, t=i * 0.1))
    assert r.rule == "host_sweep" and r.score == 1.0
    tr2 = BehaviorTracker()
    for i in range(300):
        r = tr2.update(rec(dst="10.0.0.1", dport=80, t=i * 0.05, pkts=20, nbytes=3000))
    assert r.rule == "connection_flood" and r.score == 1.0


def test_severity_bands():
    (_, low), (t_med, med), (t_high, high), (t_crit, crit) = config.SEVERITY_BANDS
    assert (low, med, high, crit) == ("Low", "Medium", "High", "Critical")
    assert severity_for(0) == low and severity_for(t_med - 0.1) == low
    assert severity_for(t_med) == med and severity_for(t_high - 0.1) == med
    assert severity_for(t_high) == high and severity_for(t_crit - 0.1) == high
    assert severity_for(t_crit) == crit and severity_for(100) == crit


def test_benign_scores_seen_live_stay_low():
    """Highest benign score observed in two real normal-use sessions was 48.7 (must stay Low)."""
    assert severity_for(48.7) == "Low"
    assert severity_for(60.2) == "Medium"          # lowest sampled attack incident


def test_risk_formula_and_explanations():
    assert compute_risk(1, 1, BehaviorResult(1.0, "port_scan", "scan")).risk == 100.0
    r = compute_risk(0.04, 0.93)                         # the real live "unusual but harmless" case
    assert abs(r.risk - 29.9) < 0.1 and r.severity == "Low"
    r = compute_risk(0.52, 0.30)                         # the borderline RF flows seen live
    assert r.severity == "Low"


def test_behavior_floor_raises_to_high_only_with_strong_evidence():
    strong = compute_risk(0.0, 0.0, BehaviorResult(0.9, "port_scan", "scan"))
    assert strong.risk == config.B_FLOOR_SCORE and strong.severity == "High"
    weak = compute_risk(0.0, 0.0, BehaviorResult(0.5, "port_scan", "scan"))
    assert weak.risk == 10.0 and weak.severity == "Low"


def test_behavior_reports_when_the_activity_began():
    tr = BehaviorTracker()
    r = None
    for k, port in enumerate(range(1, 31)):
        flow = rec(dport=port, t=100.0 + k * 0.1 + 1.0)
        flow["start_ts"] = 100.0 + k * 0.1                      # probe sent 1 s before its flow ended
        r = tr.update(flow)
    assert r.rule == "port_scan" and abs(r.since - 100.0) < 1e-9
