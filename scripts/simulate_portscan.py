r"""Offline demo: inject a synthetic port scan (plus some normal flows) into the whole
pipeline with the REAL trained models, and show the incident it raises. No network needed.

    python scripts\simulate_portscan.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from cybersentinel import config  # noqa: E402
from cybersentinel.db.repository import Repository  # noqa: E402
from cybersentinel.flow.flow_manager import FlowManager  # noqa: E402
from cybersentinel.flow.models import ACK, RST, SYN, PacketInfo  # noqa: E402
from cybersentinel.ml.inference import Detector  # noqa: E402
from cybersentinel.pipeline import DetectionPipeline  # noqa: E402


def main() -> None:
    pipe = DetectionPipeline(Detector(config.MODEL_DIR), Repository(":memory:"), capture=False)
    fm = FlowManager()
    t = 1000.0
    # normal-looking web session
    fm.add_packet(PacketInfo(t, "192.168.1.5", "93.184.216.34", 50000, 443, "TCP", 0, SYN))
    for i in range(20):
        fm.add_packet(PacketInfo(t + 0.05 * (i + 1), "93.184.216.34" if i % 2 else "192.168.1.5",
                                 "192.168.1.5" if i % 2 else "93.184.216.34",
                                 443 if i % 2 else 50000, 50000 if i % 2 else 443, "TCP", 900, ACK))
    # SYN scan: attacker probes 80 ports on one victim, closed ports answer with RST
    for k, port in enumerate(range(1, 81)):
        ts = t + 2 + 0.01 * k
        fm.add_packet(PacketInfo(ts, "192.168.1.50", "192.168.1.20", 40000 + k, port, "TCP", 0, SYN))
        fm.add_packet(PacketInfo(ts + 0.001, "192.168.1.20", "192.168.1.50", port, 40000 + k, "TCP", 0, RST | ACK))
    fm.flush_all()
    records = []
    while not fm.completed.empty():
        records.append(fm.completed.get_nowait())
    records.sort(key=lambda r: r["end_ts"])
    results = pipe.process(records)

    worst = max(results, key=lambda r: r["risk"].risk)
    scan = [r for r in results if r["record"]["src_ip"] == "192.168.1.50"]
    print(f"{len(records)} flows scored | scan flows: {len(scan)}")
    print("sample scan-flow scores: P(attack) first/last =",
          f"{scan[0]['scores']['p_attack']:.2f}/{scan[-1]['scores']['p_attack']:.2f}")
    print("\nIncidents raised:")
    for inc in pipe.repo.list_incidents():
        print(f"  #{inc['id']} [{inc['severity']}] risk {inc['max_risk']} {inc['src_ip']} -> {inc['dst_ip']} "
              f"({inc['count']} flows, rule={inc['rule']})")
        for reason in inc["reasons"]:
            print("     -", reason)
    web = [r for r in results if r["record"]["src_ip"] == "192.168.1.5"]
    print(f"\nNormal web flow -> risk {web[0]['risk'].risk} ({web[0]['risk'].severity})")


if __name__ == "__main__":
    main()
