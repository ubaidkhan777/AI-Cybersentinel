import math

from cybersentinel.flow.features import FEATURE_NAMES, feature_vector
from cybersentinel.flow.flow_manager import FlowManager
from cybersentinel.flow.models import ACK, FIN, RST, SYN, PacketInfo


def pkt(ts, src, sport, dst, dport, n=0, flags=0, proto="TCP"):
    return PacketInfo(ts, src, dst, sport, dport, proto, n, flags)


def drain(m):
    out = []
    while not m.completed.empty():
        out.append(m.completed.get_nowait())
    return out


def test_two_directions_form_one_flow():
    m = FlowManager()
    m.add_packet(pkt(0.0, "10.0.0.1", 5000, "10.0.0.2", 80, 100, SYN))
    m.add_packet(pkt(0.5, "10.0.0.2", 80, "10.0.0.1", 5000, 300, SYN | ACK))
    m.add_packet(pkt(1.0, "10.0.0.1", 5000, "10.0.0.2", 80, 200, ACK))
    assert m.stats()["active_flows"] == 1
    m.flush_all()
    (r,) = drain(m)
    assert (r["src_ip"], r["dst_port"]) == ("10.0.0.1", 80)   # forward = first packet
    assert (r["fwd_packets"], r["bwd_packets"]) == (2, 1)
    assert (r["fwd_bytes"], r["bwd_bytes"]) == (300, 300)
    assert r["duration"] == 1.0
    assert math.isclose(r["packets_per_s"], 3.0)
    assert math.isclose(r["bytes_per_s"], 600.0)
    assert math.isclose(r["iat_mean"], 0.5)
    assert math.isclose(r["pkt_len_mean"], 200.0)
    assert math.isclose(r["pkt_len_std"], 100.0)               # sample std of 100,300,200
    assert (r["syn_count"], r["ack_count"]) == (2, 2)             # flag metadata still recorded
    assert math.isclose(r["iat_max"], 0.5) and math.isclose(r["iat_std"], 0.0, abs_tol=1e-9)
    assert math.isclose(r["fwd_pkt_len_mean"], 150.0)             # (100+200)/2
    assert math.isclose(r["bwd_pkt_len_mean"], 300.0)


def test_idle_timeout_via_expire():
    m = FlowManager(idle_timeout=15)
    m.add_packet(pkt(0.0, "a", 1, "b", 2, 10, proto="UDP"))
    assert m.expire(10.0) == 0
    assert m.expire(16.0) == 1
    assert drain(m)[0]["end_reason"] == "idle"


def test_idle_gap_splits_flow_on_new_packet():
    m = FlowManager(idle_timeout=15)
    m.add_packet(pkt(0.0, "a", 1, "b", 2, 10, proto="UDP"))
    m.add_packet(pkt(20.0, "a", 1, "b", 2, 10, proto="UDP"))
    assert len(drain(m)) == 1 and m.stats()["active_flows"] == 1


def test_active_timeout_splits_long_flow():
    m = FlowManager(idle_timeout=15, active_timeout=60)
    for t in range(0, 70, 5):
        m.add_packet(pkt(float(t), "a", 1, "b", 2, 10, proto="UDP"))
    done = drain(m)
    assert len(done) == 1 and done[0]["end_reason"] == "active"


def test_rst_ends_flow():
    m = FlowManager()
    m.add_packet(pkt(0.0, "a", 1, "b", 2, 0, SYN))
    m.add_packet(pkt(0.1, "b", 2, "a", 1, 0, RST | ACK))
    assert m.completed.empty()                 # held open during the grace period
    m.expire(3.0)
    (r,) = drain(m)
    assert r["end_reason"] == "tcp_end" and r["rst_count"] == 1


def test_fin_from_both_sides_ends_flow():
    m = FlowManager()
    m.add_packet(pkt(0.0, "a", 1, "b", 2, 0, ACK))
    m.add_packet(pkt(0.1, "a", 1, "b", 2, 0, FIN | ACK))
    assert m.completed.empty()
    m.add_packet(pkt(0.2, "b", 2, "a", 1, 0, FIN | ACK))
    m.expire(3.0)
    (r,) = drain(m)
    assert r["fin_count"] == 2


def test_max_flows_evicts_stalest():
    m = FlowManager(max_flows=2)
    m.add_packet(pkt(0.0, "a", 1, "b", 2, proto="UDP"))
    m.add_packet(pkt(1.0, "c", 3, "d", 4, proto="UDP"))
    m.add_packet(pkt(2.0, "e", 5, "f", 6, proto="UDP"))
    (r,) = drain(m)
    assert r["end_reason"] == "evicted" and r["src_ip"] == "a"
    assert m.stats()["active_flows"] == 2


def test_single_packet_flow_has_safe_zeros():
    m = FlowManager()
    m.add_packet(pkt(5.0, "a", 1, "b", 2, 40, SYN))
    m.flush_all()
    (r,) = drain(m)
    assert r["duration"] == 0 and r["bytes_per_s"] == 0 and r["iat_mean"] == 0
    assert r["pkt_len_std"] == 0


def test_feature_vector_has_14_values_in_order():
    m = FlowManager()
    m.add_packet(pkt(0.0, "a", 1, "b", 2, 10, SYN))
    m.flush_all()
    (r,) = drain(m)
    vec = feature_vector(r)
    assert len(vec) == len(FEATURE_NAMES) == 14
    assert vec[FEATURE_NAMES.index("fwd_pkt_len_mean")] == 10.0
    assert "syn_count" not in FEATURE_NAMES and "ack_count" not in FEATURE_NAMES


def test_late_packet_after_close_joins_same_flow():
    m = FlowManager()
    m.add_packet(pkt(0.0, "a", 1, "b", 2, 0, ACK))
    m.add_packet(pkt(0.1, "a", 1, "b", 2, 0, FIN | ACK))
    m.add_packet(pkt(0.2, "b", 2, "a", 1, 0, FIN | ACK))
    m.add_packet(pkt(0.3, "b", 2, "a", 1, 0, RST))     # stray RST right after close
    m.expire(5.0)
    done = drain(m)
    assert len(done) == 1                                # no extra 1-packet RST flow
    assert done[0]["rst_count"] == 1 and done[0]["fin_count"] == 2


def test_packet_long_after_close_starts_new_flow():
    m = FlowManager()
    m.add_packet(pkt(0.0, "a", 1, "b", 2, 0, RST))
    m.add_packet(pkt(10.0, "a", 1, "b", 2, 0, SYN))      # port reused later
    (r,) = drain(m)
    assert r["end_reason"] == "tcp_end"
    assert m.stats()["active_flows"] == 1


def test_iat_std_and_max_with_uneven_gaps():
    m = FlowManager()
    for t in (0.0, 1.0, 1.5, 4.5):                     # gaps 1.0, 0.5, 3.0
        m.add_packet(pkt(t, "a", 1, "b", 2, 10, proto="UDP"))
    m.flush_all()
    (r,) = drain(m)
    assert math.isclose(r["iat_mean"], 1.5)
    assert math.isclose(r["iat_max"], 3.0)
    assert math.isclose(r["iat_std"], math.sqrt(((1.0-1.5)**2 + (0.5-1.5)**2 + (3.0-1.5)**2) / 2))
