r"""Fill a SEPARATE demo database with realistic incidents so you can explore the dashboard
without waiting for attacks. Uses real CICIDS2017 flow samples (scored by your trained models)
plus a synthetic port scan. Addresses are from documentation ranges (not real hosts).

    python scripts\seed_demo_data.py
    python scripts\run_api.py --no-capture --db data\demo.db
    python scripts\run_dashboard.py
"""
import argparse
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import numpy as np  # noqa: E402

from cybersentinel import config  # noqa: E402
from cybersentinel.db.repository import Repository  # noqa: E402
from cybersentinel.flow.features import FEATURE_NAMES  # noqa: E402
from cybersentinel.flow.flow_manager import FlowManager  # noqa: E402
from cybersentinel.flow.models import ACK, RST, SYN, PacketInfo  # noqa: E402
from cybersentinel.ml.inference import Detector  # noqa: E402
from cybersentinel.ml.train import load  # noqa: E402
from cybersentinel.pipeline import DetectionPipeline  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", type=Path, default=ROOT / "data" / "demo.db")
    ap.add_argument("--data", type=Path, default=ROOT / "data" / "processed" / "cicids2017_14f.parquet")
    args = ap.parse_args()
    if args.db.exists():
        args.db.unlink()
    args.db.parent.mkdir(parents=True, exist_ok=True)

    rng = np.random.default_rng(7)
    df = load(args.data)
    now = time.time()
    records = []

    def add(row, src, dst, ts, dport):
        r = {f: float(row[f]) for f in FEATURE_NAMES}
        r.update(src_ip=src, src_port=int(rng.integers(20000, 60000)), dst_ip=dst, dst_port=dport,
                 proto="TCP", start_ts=ts - float(row["duration"]), end_ts=ts)
        records.append(r)

    benign = df[df["label"] == "BENIGN"].sample(500, random_state=1)
    for k, (_, row) in enumerate(benign.iterrows()):
        add(row, "192.168.1.5", f"198.51.100.{k % 200 + 1}", now - 900 + rng.uniform(0, 880), int(row["dst_port"]) if row["dst_port"] > 0 else 443)

    attackers = {l: f"203.0.113.{10 + i}" for i, l in enumerate(
        [x for x in sorted(df["label"].unique()) if x not in ("BENIGN", "Heartbleed", "Infiltration")])}
    for label, ip in attackers.items():
        part = df[df["label"] == label]
        part = part.sample(min(60, len(part)), random_state=2)
        t0 = now - rng.uniform(60, 800)
        for k, (_, row) in enumerate(part.iterrows()):
            add(row, ip, "192.168.1.20", t0 + 0.2 * k, int(row["dst_port"]) if row["dst_port"] > 0 else 80)

    fm = FlowManager()                       # synthetic SYN port scan, 80 ports
    t0 = now - 120
    for k, port in enumerate(range(1, 81)):
        ts = t0 + 0.01 * k
        fm.add_packet(PacketInfo(ts, "203.0.113.99", "192.168.1.20", 40000 + k, port, "TCP", 0, SYN))
        fm.add_packet(PacketInfo(ts + .001, "192.168.1.20", "203.0.113.99", port, 40000 + k, "TCP", 0, RST | ACK))
    fm.flush_all()
    while not fm.completed.empty():
        records.append(fm.completed.get_nowait())

    records.sort(key=lambda r: r["end_ts"])
    pipe = DetectionPipeline(Detector(config.MODEL_DIR), Repository(args.db), capture=False)
    for i in range(0, len(records), 300):
        pipe.process(records[i:i + 300])
    inc = pipe.repo.list_incidents(limit=100)
    print(f"Seeded {len(records)} flows -> {len(inc)} incidents in {args.db}")
    for i in inc:
        print(f"  #{i['id']:<3} {i['severity']:<8} risk {i['max_risk']:<6} {i['src_ip']:<15} {i['count']:>3} flows  {i['rule'] or 'ml-model'}")


if __name__ == "__main__":
    main()
