"""Phase 1 check: capture a few packets (metadata only) from one interface.

Run as Administrator:
    python scripts/capture_test.py --iface "Wi-Fi" --count 20
Omit --iface to use Scapy's default interface.
"""
import argparse
from scapy.all import sniff, IP, TCP, UDP


def summarize(pkt) -> str | None:
    if IP not in pkt:
        return None
    ip = pkt[IP]
    if TCP in pkt:
        proto, sport, dport = "TCP", pkt[TCP].sport, pkt[TCP].dport
    elif UDP in pkt:
        proto, sport, dport = "UDP", pkt[UDP].sport, pkt[UDP].dport
    else:
        return None
    return f"{proto} {ip.src}:{sport} -> {ip.dst}:{dport} len={len(pkt)}"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--iface", default=None)
    ap.add_argument("--count", type=int, default=20)
    ap.add_argument("--timeout", type=int, default=30)
    args = ap.parse_args()

    seen = 0

    def on_packet(pkt):
        nonlocal seen
        line = summarize(pkt)
        if line:
            seen += 1
            print(f"[{seen:>3}] {line}")

    sniff(iface=args.iface, prn=on_packet, store=False,
          count=args.count, timeout=args.timeout)
    print(f"\nDone. {seen} TCP/UDP packets summarized (no payloads stored).")


if __name__ == "__main__":
    main()
