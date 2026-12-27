r"""Capture live flows from your own machine and save them to CSV.

Used for (a) checking our live features look like CICIDS2017's and (b) later
testing the models on your own traffic. Needs an Administrator prompt.

    python scripts\collect_live_flows.py --iface "Wi-Fi" --seconds 300

The CSV holds IP addresses and ports (metadata only) -- keep it local;
data\processed\ is git-ignored.
"""
import argparse
import csv
import queue
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from cybersentinel.capture.sniffer import CaptureEngine  # noqa: E402
from cybersentinel.flow.flow_manager import FlowManager  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--iface", default=None)
    ap.add_argument("--seconds", type=int, default=300)
    ap.add_argument("--out", type=Path, default=ROOT / "data" / "processed" / "live_flows.csv")
    args = ap.parse_args()

    manager = FlowManager()
    engine = CaptureEngine(manager, iface=args.iface)
    rows = []
    engine.start()
    print(f"Capturing {args.seconds}s on {args.iface or 'default'} - use the PC normally...")
    end = time.time() + args.seconds
    try:
        while time.time() < end:
            try:
                rows.append(manager.completed.get(timeout=0.5))
            except queue.Empty:
                pass
    except KeyboardInterrupt:
        pass
    finally:
        engine.stop()
        while not manager.completed.empty():
            rows.append(manager.completed.get_nowait())

    if not rows:
        print("No flows captured.")
        return
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with open(args.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print(f"Saved {len(rows)} flows to {args.out}  (dropped packets: {engine.dropped})")


if __name__ == "__main__":
    main()
