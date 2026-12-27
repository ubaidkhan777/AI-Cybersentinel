"""Phase 1 check: can Scapy see your network interfaces (via Npcap)?

Run:  python scripts/check_interfaces.py
"""
from scapy.all import conf


def main() -> None:
    print(f"Scapy version : {__import__('scapy').VERSION}")
    print(f"Default iface : {conf.iface}\n")
    print(f"{'#':<3} {'Name':<40} {'IP':<16} Description")
    print("-" * 90)
    for i, iface in enumerate(conf.ifaces.values()):
        name = getattr(iface, "name", "?")
        ip = getattr(iface, "ip", "") or ""
        desc = getattr(iface, "description", "") or ""
        print(f"{i:<3} {name:<40} {ip:<16} {desc}")
    print("\nIf the list is empty or only shows loopback, Npcap is missing or "
          "was installed without WinPcap API-compatible mode.")


if __name__ == "__main__":
    main()
