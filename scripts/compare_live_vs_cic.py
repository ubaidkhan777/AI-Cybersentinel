r"""Compare our live features with CICIDS2017 benign traffic.

If a feature's live values are wildly different in scale (e.g. 1000x), the
mapping or units are wrong and the models would misjudge live traffic.

    python scripts\compare_live_vs_cic.py
"""
import argparse
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from cybersentinel.flow.features import FEATURE_NAMES  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cic", type=Path, default=ROOT / "data" / "processed" / "cicids2017_14f.parquet")
    ap.add_argument("--live", type=Path, default=ROOT / "data" / "processed" / "live_flows.csv")
    args = ap.parse_args()

    cic = pd.read_parquet(args.cic)
    cic = cic[cic["is_attack"] == 0]
    live = pd.read_csv(args.live)
    live = live[live["end_reason"] != "shutdown"]      # partial flows cut by stopping capture
    print(f"CIC benign flows: {len(cic)}   live flows (excluding shutdown): {len(live)}\n")

    print(f"{'feature':<15}{'CIC p50':>12}{'live p50':>12}{'CIC p95':>14}{'live p95':>14}  note")
    for f in FEATURE_NAMES:
        c50, c95 = cic[f].quantile(.5), cic[f].quantile(.95)
        l50, l95 = live[f].quantile(.5), live[f].quantile(.95)
        note = ""
        if c95 > 0 and l95 > 0 and not (0.01 <= l95 / c95 <= 100):
            note = "<-- scale differs >100x, check units/mapping"
        print(f"{f:<15}{c50:>12.4g}{l50:>12.4g}{c95:>14.4g}{l95:>14.4g}  {note}")
    print("\nExpect differences (different networks and apps); look for unit-sized gaps only.")


if __name__ == "__main__":
    main()
