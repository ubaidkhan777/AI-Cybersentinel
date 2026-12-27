r"""Phase 2 demo: capture live traffic and print each flow as it completes.

Run from an Administrator Command Prompt with the venv active:
    python scripts\live_flows.py --iface "Wi-Fi" --seconds 60
Press Ctrl+C to stop early.
"""
import argparse
import queue
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cybersentinel.capture.sniffer import CaptureEngine  # noqa: E402
from cybersentinel.flow.flow_manager import FlowManager  # noqa: E402

HEADER = (f"{'proto':<5} {'flow':<45} {'dur(s)':>7} {'fwd/bwd pkts':>13} "
          f"{'fwd/bwd bytes':>15} {'SYN':>3} {'RST':>3} {'FIN':>3}  end")


def row(r: dict) -> str:
    flow = f"{r['src_ip']}:{r['src_port']} -> {r['dst_ip']}:{r['dst_port']}"
    return (f"{r['proto']:<5} {flow:<45} {r['duration']:>7.2f} "
            f"{r['fwd_packets']:>6}/{r['bwd_packets']:<6} "
            f"{int(r['fwd_bytes']):>7}/{int(r['bwd_bytes']):<7} "
            f"{r['syn_count']:>3} {r['rst_count']:>3} {r['fin_count']:>3}  {r['end_reason']}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--iface", default=None)
    ap.add_argument("--seconds", type=int, default=60)
    args = ap.parse_args()

    manager = FlowManager()
    engine = CaptureEngine(manager, iface=args.iface)
    engine.start()
    print(f"Capturing on {args.iface or 'default interface'} for {args.seconds}s "
          f"(Ctrl+C to stop)\n{HEADER}")
    end = time.time() + args.seconds
    try:
        while time.time() < end:
            try:
                print(row(manager.completed.get(timeout=0.5)))
            except queue.Empty:
                pass
    except KeyboardInterrupt:
        pass
    finally:
        engine.stop()
        while not manager.completed.empty():
            print(row(manager.completed.get_nowait()))
        print(f"\nStats: {manager.stats()}  dropped_packets={engine.dropped}")


if __name__ == "__main__":
    main()
