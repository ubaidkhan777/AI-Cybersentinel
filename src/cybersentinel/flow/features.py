"""The 14-feature schema.

Every feature is chosen because it can be computed from live packet metadata
AND has a matching column in CICIDS2017 with the SAME meaning.

TCP flag counts are deliberately NOT features: in CICIDS2017 the flag columns are
0/1 indicators that do not behave like real TCP (80% of flows with data show no ACK),
so a model trained on them misjudges live traffic. Flags stay in each flow record
as metadata for the behavioral (port-scan) rules.
Order matters: models are trained and queried with exactly this order.
"""

FEATURE_NAMES = [
    "duration",          # CIC: Flow Duration (seconds here, microseconds in CIC)
    "fwd_packets",       # CIC: Total Fwd Packets
    "bwd_packets",       # CIC: Total Backward Packets
    "fwd_bytes",         # CIC: Total Length of Fwd Packets
    "bwd_bytes",         # CIC: Total Length of Bwd Packets
    "bytes_per_s",       # CIC: Flow Bytes/s
    "packets_per_s",     # CIC: Flow Packets/s
    "pkt_len_mean",      # CIC: Packet Length Mean
    "pkt_len_std",       # CIC: Packet Length Std
    "fwd_pkt_len_mean",  # CIC: Fwd Packet Length Mean
    "bwd_pkt_len_mean",  # CIC: Bwd Packet Length Mean
    "iat_mean",          # CIC: Flow IAT Mean (seconds here)
    "iat_std",           # CIC: Flow IAT Std (seconds here)
    "iat_max",           # CIC: Flow IAT Max (seconds here)
]

assert len(FEATURE_NAMES) == 14


def feature_vector(record: dict) -> list[float]:
    """Return the 14 feature values of a flow record in schema order."""
    return [float(record[name]) for name in FEATURE_NAMES]
