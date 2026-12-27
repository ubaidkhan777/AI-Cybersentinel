"""Plain data types shared by capture and flow processing (no Scapy import)."""
from dataclasses import dataclass

# TCP flag bits
FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10


@dataclass(slots=True)
class PacketInfo:
    """Metadata of one TCP/UDP packet. No payload bytes are ever kept."""
    ts: float            # capture time, epoch seconds
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    proto: str           # "TCP" or "UDP"
    payload_len: int     # L4 payload length in bytes (matches CICFlowMeter's "length")
    flags: int = 0       # TCP flag bits, 0 for UDP
