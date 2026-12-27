r"""Phase 3: turn the CICIDS2017 CSVs into a clean 14-feature training table.

    python scripts\preprocess_cicids.py
    python scripts\preprocess_cicids.py --raw data\raw --out data\processed\cicids2017_14f.parquet
"""
import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from cybersentinel.ml.preprocess import preprocess_dir, save  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--raw", type=Path, default=ROOT / "data" / "raw")
    ap.add_argument("--out", type=Path, default=ROOT / "data" / "processed" / "cicids2017_14f.parquet")
    args = ap.parse_args()

    df, rep = preprocess_dir(args.raw)
    save(df, rep, args.out)

    print(f"\n{'session':<48}{'raw':>9}{'nan':>6}{'neg':>6}{'dups':>9}{'kept':>9}")
    for name, s in rep["sessions"].items():
        print(f"{name[:47]:<48}{s['rows_raw']:>9}{s['dropped_nan']:>6}"
              f"{s['dropped_negative']:>6}{s['dropped_duplicates']:>9}{s['rows_kept']:>9}")
    print(f"\nTotal kept: {rep['total_rows']}  (benign {rep['benign_rows']}, attack {rep['attack_rows']})")
    print("\nLabel counts:")
    for label, n in df["label"].value_counts().items():
        print(f"  {label:<32}{n:>10}")
    print(f"\nSaved: {args.out}\nReport: {args.out.with_suffix('.report.json')}")


if __name__ == "__main__":
    main()
