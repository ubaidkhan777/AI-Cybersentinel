import math

import numpy as np
import pandas as pd

from cybersentinel.flow.features import FEATURE_NAMES
from cybersentinel.ml.preprocess import load_session, normalize_label, preprocess_dir

HEADER = [" Destination Port", " Flow Duration", " Total Fwd Packets", " Total Backward Packets",
          "Total Length of Fwd Packets", " Total Length of Bwd Packets", "Flow Bytes/s",
          " Flow Packets/s", " Flow IAT Mean", " Flow IAT Std", " Flow IAT Max", " Fwd Packet Length Mean",
          " Bwd Packet Length Mean", " Packet Length Mean", " Packet Length Std",
          " FIN Flag Count", " SYN Flag Count", " RST Flag Count", " ACK Flag Count",
          " Average Packet Size", " Label"]


def make_csv(path, rows):
    pd.DataFrame(rows, columns=HEADER).to_csv(path, index=False, encoding="latin1")


def row(dur=2_000_000, label="BENIGN", **kw):
    r = {" Destination Port": 80, " Flow Duration": dur, " Total Fwd Packets": 3,
         " Total Backward Packets": 2, "Total Length of Fwd Packets": 300,
         " Total Length of Bwd Packets": 700, "Flow Bytes/s": 500.0, " Flow Packets/s": 2.5,
         " Flow IAT Mean": 500_000, " Flow IAT Std": 100_000, " Flow IAT Max": 900_000,
         " Fwd Packet Length Mean": 100.0, " Bwd Packet Length Mean": 350.0, " Packet Length Mean": 200.0, " Packet Length Std": 50.0,
         " FIN Flag Count": 0, " SYN Flag Count": 1, " RST Flag Count": 0, " ACK Flag Count": 1,
         " Average Packet Size": 210.0, " Label": label}
    r.update(kw)
    return r


def test_normalize_label():
    assert normalize_label("BENIGN") == "BENIGN"
    assert normalize_label("benign") == "BENIGN"
    assert normalize_label("Web Attack \x96 Brute Force") == "Web Attack - Brute Force"
    assert normalize_label("Web Attack \ufffd XSS") == "Web Attack - XSS"
    assert normalize_label("DoS Hulk") == "DoS Hulk"


def test_load_session_cleans_and_maps(tmp_path):
    p = tmp_path / "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv"
    make_csv(p, [
        row(),                                                         # good
        row(),                                                         # exact duplicate
        row(dur=0, **{"Flow Bytes/s": np.inf, " Flow Packets/s": np.nan}),  # zero duration
        row(dur=-1),                                                   # negative duration
        row(**{" Packet Length Std": np.nan}),                         # NaN feature
        row(label="Web Attack \x96 Brute Force", dur=3_000_000),
    ])
    df, rep = load_session(p)
    assert list(df.columns[:14]) != [] and set(FEATURE_NAMES) <= set(df.columns)
    assert rep["rows_raw"] == 6
    assert rep["dropped_duplicates"] == 1
    assert rep["dropped_negative"] == 1
    assert rep["dropped_nan"] == 1
    assert rep["rows_kept"] == 3
    good = df.iloc[0]
    assert math.isclose(good["duration"], 2.0, rel_tol=1e-6)       # us -> s
    assert math.isclose(good["iat_mean"], 0.5, rel_tol=1e-6)
    assert good["fwd_bytes"] == 300
    assert math.isclose(good["iat_std"], 0.1, rel_tol=1e-5) and math.isclose(good["iat_max"], 0.9, rel_tol=1e-5)
    assert good["fwd_pkt_len_mean"] == 100 and good["bwd_pkt_len_mean"] == 350
    zero = df[df["duration"] == 0].iloc[0]
    assert zero["bytes_per_s"] == 0 and zero["packets_per_s"] == 0  # inf/NaN -> 0
    assert set(df["label"]) == {"BENIGN", "Web Attack - Brute Force"}
    assert df.loc[df["label"] != "BENIGN", "is_attack"].eq(1).all()
    assert (df["day"] == "friday").all() and (df["session"] == p.stem).all()


def test_preprocess_dir_combines_sessions(tmp_path):
    make_csv(tmp_path / "Monday-WorkingHours.pcap_ISCX.csv", [row(), row(dur=5_000_000)])
    make_csv(tmp_path / "Tuesday-WorkingHours.pcap_ISCX.csv", [row(label="FTP-Patator")])
    df, rep = preprocess_dir(tmp_path)
    assert rep["total_rows"] == 3 and rep["benign_rows"] == 2 and rep["attack_rows"] == 1
    assert rep["feature_order"] == FEATURE_NAMES
    assert set(df["session"].astype(str)) == {"Monday-WorkingHours.pcap_ISCX",
                                              "Tuesday-WorkingHours.pcap_ISCX"}
