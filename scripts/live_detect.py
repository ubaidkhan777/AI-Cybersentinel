r"""Phase 4 live check: capture traffic and score every finished flow with both models.

Browse normally while it runs: nearly everything should score LOW. The summary at the end
is your real-world false-positive check.

    python scripts\live_detect.py --iface "Wi-Fi" --seconds 120
(needs an Administrator prompt, venv active, models trained)
"""
import argparse
import queue
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from cybersentinel.capture.sniffer import CaptureEngine  # noqa: E402
from cybersentinel.flow.flow_manager import FlowManager  # noqa: E402
from cybersentinel.ml.inference import Detector  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--iface", default=None)
    ap.add_argument("--seconds", type=int, default=120)
    ap.add_argument("--p-threshold", type=float, default=0.5, help="Random Forest attack probability")
    ap.add_argument("--a-threshold", type=float, default=0.9, help="normalized anomaly score 0-1")
    args = ap.parse_args()

    det = Detector()
    manager = FlowManager()
    engine = CaptureEngine(manager, iface=args.iface)
    engine.start()
    print(f"Scoring live flows on {args.iface or 'default'} for {args.seconds}s (Ctrl+C to stop)\n"
          f"{'flow':<46}{'proto':<6}{'dur':>7}{'pkts':>7}{'P(attack)':>11}{'anomaly':>9}  flag")

    total = rf_flags = if_flags = 0
    flagged_rows = []

    def drain_and_score() -> None:
        nonlocal total, rf_flags, if_flags
        batch = []
        while True:
            try:
                batch.append(manager.completed.get_nowait())
            except queue.Empty:
                break
        for r, s in zip(batch, det.score(batch)):
            total += 1
            f_rf, f_if = s["p_attack"] >= args.p_threshold, s["anomaly"] >= args.a_threshold
            rf_flags += f_rf
            if_flags += f_if
            flag = ("RF " if f_rf else "") + ("ANOM" if f_if else "")
            line = (f"{r['src_ip']}:{r['src_port']}->{r['dst_ip']}:{r['dst_port']}"[:45].ljust(46)
                    + f"{r['proto']:<6}{r['duration']:>7.2f}{r['fwd_packets'] + r['bwd_packets']:>7}"
                    + f"{s['p_attack']:>11.3f}{s['anomaly']:>9.3f}  {flag}")
            if flag:
                print(line)
                flagged_rows.append(line)

    end = time.time() + args.seconds
    try:
        while time.time() < end:
            time.sleep(1.0)
            drain_and_score()
    except KeyboardInterrupt:
        pass
    finally:
        engine.stop()
        drain_and_score()

    pct = lambda n: 100.0 * n / total if total else 0.0  # noqa: E731
    print(f"\nScored {total} flows | Random Forest flagged {rf_flags} ({pct(rf_flags):.1f}%) | "
          f"anomaly >= {args.a_threshold}: {if_flags} ({pct(if_flags):.1f}%)")
    print("Only flagged flows are printed above. On normal browsing, the flagged share should be small.")


if __name__ == "__main__":
    main()
