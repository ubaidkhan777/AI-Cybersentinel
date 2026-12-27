"""Live capture: Scapy sniffs -> bounded queue -> worker feeds the FlowManager.

The sniff callback does as little as possible (parse + queue) so packets are not
missed; flow logic runs on a separate worker thread. If the queue is full the
packet is counted in `dropped` rather than blocking capture.
"""
from __future__ import annotations

import queue
import threading
import time

from scapy.all import IP, TCP, UDP, AsyncSniffer

from cybersentinel.flow.flow_manager import FlowManager
from cybersentinel.flow.models import PacketInfo


def parse_packet(pkt) -> PacketInfo | None:
    """IPv4 TCP/UDP only; returns metadata, never payload."""
    if IP not in pkt:
        return None
    ip = pkt[IP]
    if TCP in pkt:
        l4 = pkt[TCP]
        return PacketInfo(float(pkt.time), ip.src, ip.dst, l4.sport, l4.dport,
                          "TCP", len(l4.payload), int(l4.flags))
    if UDP in pkt:
        l4 = pkt[UDP]
        return PacketInfo(float(pkt.time), ip.src, ip.dst, l4.sport, l4.dport,
                          "UDP", len(l4.payload), 0)
    return None


class CaptureEngine:
    def __init__(self, manager: FlowManager, iface: str | None = None,
                 queue_size: int = 50_000):
        self.manager = manager
        self.iface = iface
        self.dropped = 0
        self._q: queue.Queue[PacketInfo] = queue.Queue(maxsize=queue_size)
        self._stop = threading.Event()
        self._worker = threading.Thread(target=self._run, name="flow-worker", daemon=True)
        self._sniffer = AsyncSniffer(iface=iface, prn=self._on_packet, store=False)

    def _on_packet(self, pkt) -> None:
        info = parse_packet(pkt)
        if info is None:
            return
        try:
            self._q.put_nowait(info)
        except queue.Full:
            self.dropped += 1

    def _run(self) -> None:
        last_sweep = time.time()
        while not self._stop.is_set():
            try:
                self.manager.add_packet(self._q.get(timeout=0.5))
            except queue.Empty:
                pass
            now = time.time()
            if now - last_sweep >= 1.0:
                self.manager.expire(now)
                last_sweep = now

    def start(self) -> None:
        self._worker.start()
        self._sniffer.start()

    def stop(self) -> None:
        if self._sniffer.running:
            self._sniffer.stop()
        self._stop.set()
        self._worker.join(timeout=3)
        while not self._q.empty():          # drain what is left
            self.manager.add_packet(self._q.get_nowait())
        self.manager.flush_all("shutdown")
