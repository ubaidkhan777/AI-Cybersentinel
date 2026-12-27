"""CICIDS2017 (MachineLearningCSV) -> our 14-feature schema.

What this does, file by file (each CSV is one capture session):
  1. keep only the 14 columns we can also compute from live capture (+ label, dst_port)
  2. match columns by normalized name (the CSVs have padded names like " Flow Duration")
  3. clean: inf/NaN, negative values, exact duplicate rows
  4. convert time units to seconds so they match live features
  5. normalize labels (fixes the garbled "Web Attack ? Brute Force" characters)
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import numpy as np
import pandas as pd

from cybersentinel.flow.features import FEATURE_NAMES


def _norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", str(name).lower())


# CICIDS2017 column  ->  our feature
CIC_TO_FEATURE = {_norm(k): v for k, v in {
    "Flow Duration": "duration",
    "Total Fwd Packets": "fwd_packets",
    "Total Backward Packets": "bwd_packets",
    "Total Length of Fwd Packets": "fwd_bytes",
    "Total Length of Bwd Packets": "bwd_bytes",
    "Flow Bytes/s": "bytes_per_s",
    "Flow Packets/s": "packets_per_s",
    "Packet Length Mean": "pkt_len_mean",
    "Packet Length Std": "pkt_len_std",
    "Fwd Packet Length Mean": "fwd_pkt_len_mean",
    "Bwd Packet Length Mean": "bwd_pkt_len_mean",
    "Flow IAT Mean": "iat_mean",
    "Flow IAT Std": "iat_std",
    "Flow IAT Max": "iat_max",
}.items()}
assert set(CIC_TO_FEATURE.values()) == set(FEATURE_NAMES)

LABEL_KEYS = {"label"}
DST_PORT_KEYS = {"destinationport", "dstport"}
WANTED = set(CIC_TO_FEATURE) | LABEL_KEYS | DST_PORT_KEYS

MICROSECOND_FEATURES = ["duration", "iat_mean", "iat_std", "iat_max"]   # CIC stores microseconds
RATE_FEATURES = ["bytes_per_s", "packets_per_s"]  # CIC gives inf/NaN when duration is 0


def normalize_label(value) -> str:
    s = re.sub(r"[^\x20-\x7E]+", "-", str(value).strip())  # garbled dash -> '-'
    s = re.sub(r"\s*-\s*", " - ", s)
    s = re.sub(r"\s+", " ", s).strip()
    return "BENIGN" if s.upper() == "BENIGN" else s


def load_session(path: Path) -> tuple[pd.DataFrame, dict]:
    """Load and clean one CICIDS2017 CSV. Returns (dataframe, report)."""
    raw = pd.read_csv(path, encoding="latin1", low_memory=False,
                      usecols=lambda c: _norm(c) in WANTED)
    report = {"rows_raw": int(len(raw))}

    rename = {}
    for col in raw.columns:
        n = _norm(col)
        if n in CIC_TO_FEATURE:
            rename[col] = CIC_TO_FEATURE[n]
        elif n in LABEL_KEYS:
            rename[col] = "label"
        elif n in DST_PORT_KEYS:
            rename[col] = "dst_port"
    df = raw.rename(columns=rename)

    missing = [f for f in FEATURE_NAMES + ["label"] if f not in df.columns]
    if missing:
        raise ValueError(f"{path.name}: missing expected columns {missing}")

    df["row_order"] = np.arange(len(df), dtype=np.int32)     # original order in the file
    df[FEATURE_NAMES] = df[FEATURE_NAMES].apply(pd.to_numeric, errors="coerce")
    df[FEATURE_NAMES] = df[FEATURE_NAMES].replace([np.inf, -np.inf], np.nan)

    # Rates are undefined when duration is 0; live capture reports 0 there too.
    df[RATE_FEATURES] = df[RATE_FEATURES].fillna(0.0)

    before = len(df)
    df = df.dropna(subset=FEATURE_NAMES)
    report["dropped_nan"] = int(before - len(df))

    before = len(df)
    df = df[(df[FEATURE_NAMES] >= 0).all(axis=1)]
    report["dropped_negative"] = int(before - len(df))

    for col in MICROSECOND_FEATURES:                         # microseconds -> seconds
        df[col] = df[col] / 1e6

    df["label"] = df["label"].map(normalize_label)
    df["is_attack"] = (df["label"] != "BENIGN").astype("int8")
    if "dst_port" not in df.columns:
        df["dst_port"] = -1
    df["dst_port"] = pd.to_numeric(df["dst_port"], errors="coerce").fillna(-1).astype("int32")

    before = len(df)
    df = df.drop_duplicates(subset=FEATURE_NAMES + ["label"])
    report["dropped_duplicates"] = int(before - len(df))

    df["session"] = path.stem
    df["day"] = path.stem.split("-")[0].lower()
    df[FEATURE_NAMES] = df[FEATURE_NAMES].astype("float32")

    report["rows_kept"] = int(len(df))
    report["labels"] = {str(k): int(v) for k, v in df["label"].value_counts().items()}
    return df.reset_index(drop=True), report


def preprocess_dir(raw_dir: Path) -> tuple[pd.DataFrame, dict]:
    files = sorted(Path(raw_dir).rglob("*.csv"))
    if not files:
        raise FileNotFoundError(f"No CSV files found under {raw_dir}")
    frames, sessions = [], {}
    for f in files:
        df, rep = load_session(f)
        frames.append(df)
        sessions[f.stem] = rep
    out = pd.concat(frames, ignore_index=True)
    out["label"] = out["label"].astype("category")
    out["session"] = out["session"].astype("category")
    report = {
        "feature_order": FEATURE_NAMES,
        "total_rows": int(len(out)),
        "benign_rows": int((out["is_attack"] == 0).sum()),
        "attack_rows": int((out["is_attack"] == 1).sum()),
        "sessions": sessions,
    }
    return out, report


def save(df: pd.DataFrame, report: dict, out_path: Path) -> None:
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    df.to_parquet(out_path, index=False)
    out_path.with_suffix(".report.json").write_text(json.dumps(report, indent=2))
