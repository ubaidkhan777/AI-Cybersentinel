"""Bidirectional flow tracking.

A flow = all packets sharing (protocol, endpoint A, endpoint B), either direction.
"Forward" is the direction of the first packet seen. A flow is finished when:
  * idle    : no packet for FLOW_IDLE_TIMEOUT_S
  * active  : it has lived FLOW_ACTIVE_TIMEOUT_S (long flows are split)
  * tcp_end : a RST, or a FIN from both sides (flow stays open for a short grace
              period so late ACK/RST packets join it instead of forming new flows)
  * evicted : too many active flows, the stalest is pushed out
  * shutdown: capture stopped
Finished flows are put on `completed` (a thread-safe queue) as plain dicts.
"""
from __future__ import annotations

import math
import queue
import threading

from cybersentinel import config
from cybersentinel.flow.models import ACK, FIN, RST, SYN, PacketInfo


CLOSE_GRACE_S = 2.0


def make_key(p: PacketInfo) -> tuple:
    a, b = (p.src_ip, p.src_port), (p.dst_ip, p.dst_port)
    return (p.proto, *sorted((a, b)))


class Flow:
    __slots__ = ("key", "proto", "fwd_ep", "bwd_ep", "start_ts", "last_ts",
                 "fwd_packets", "bwd_packets", "fwd_bytes", "bwd_bytes",
                 "n", "len_sum", "len_sumsq",
                 "prev_ts", "iat_n", "iat_sum", "iat_sumsq", "iat_max",
                 "syn", "ack", "rst", "fin_fwd", "fin_bwd", "closing_ts")

    def __init__(self, key: tuple, p: PacketInfo):
        self.key = key
        self.proto = p.proto
        self.fwd_ep = (p.src_ip, p.src_port)
        self.bwd_ep = (p.dst_ip, p.dst_port)
        self.start_ts = self.last_ts = p.ts
        self.fwd_packets = self.bwd_packets = 0
        self.fwd_bytes = self.bwd_bytes = 0
        self.n = 0
        self.len_sum = self.len_sumsq = 0.0
        self.prev_ts = None
        self.iat_n = 0
        self.iat_sum = self.iat_sumsq = self.iat_max = 0.0
        self.syn = self.ack = self.rst = 0
        self.fin_fwd = self.fin_bwd = 0
        self.closing_ts = None   # set when the TCP connection has ended

    def add(self, p: PacketInfo) -> None:
        forward = (p.src_ip, p.src_port) == self.fwd_ep
        if forward:
            self.fwd_packets += 1
            self.fwd_bytes += p.payload_len
        else:
            self.bwd_packets += 1
            self.bwd_bytes += p.payload_len
        if self.prev_ts is not None:               # inter-arrival time, both directions
            gap = max(p.ts - self.prev_ts, 0.0)
            self.iat_n += 1
            self.iat_sum += gap
            self.iat_sumsq += gap * gap
            self.iat_max = max(self.iat_max, gap)
        self.prev_ts = p.ts
        self.n += 1
        self.len_sum += p.payload_len
        self.len_sumsq += p.payload_len * p.payload_len
        self.last_ts = max(self.last_ts, p.ts)
        if p.proto == "TCP":
            if p.flags & SYN:
                self.syn += 1
            if p.flags & ACK:
                self.ack += 1
            if p.flags & RST:
                self.rst += 1
            if p.flags & FIN:
                if forward:
                    self.fin_fwd += 1
                else:
                    self.fin_bwd += 1

    def is_tcp_finished(self) -> bool:
        return self.rst > 0 or (self.fin_fwd > 0 and self.fin_bwd > 0)

    def to_record(self, reason: str) -> dict:
        duration = max(self.last_ts - self.start_ts, 0.0)
        total_bytes = self.fwd_bytes + self.bwd_bytes
        mean = self.len_sum / self.n if self.n else 0.0
        if self.n > 1:  # sample standard deviation, as CICFlowMeter reports it
            var = (self.len_sumsq - self.n * mean * mean) / (self.n - 1)
            std = math.sqrt(max(var, 0.0))
        else:
            std = 0.0
        iat_mean = self.iat_sum / self.iat_n if self.iat_n else 0.0
        if self.iat_n > 1:
            iat_var = (self.iat_sumsq - self.iat_n * iat_mean * iat_mean) / (self.iat_n - 1)
            iat_std = math.sqrt(max(iat_var, 0.0))
        else:
            iat_std = 0.0
        return {
            # metadata (not model features)
            "src_ip": self.fwd_ep[0], "src_port": self.fwd_ep[1],
            "dst_ip": self.bwd_ep[0], "dst_port": self.bwd_ep[1],
            "proto": self.proto,
            "start_ts": self.start_ts, "end_ts": self.last_ts,
            "end_reason": reason,
            # the 14 model features (+ flag metadata below)
            "duration": duration,
            "fwd_packets": self.fwd_packets,
            "bwd_packets": self.bwd_packets,
            "fwd_bytes": self.fwd_bytes,
            "bwd_bytes": self.bwd_bytes,
            "bytes_per_s": total_bytes / duration if duration > 0 else 0.0,
            "packets_per_s": self.n / duration if duration > 0 else 0.0,
            "pkt_len_mean": mean,
            "pkt_len_std": std,
            "fwd_pkt_len_mean": self.fwd_bytes / self.fwd_packets if self.fwd_packets else 0.0,
            "bwd_pkt_len_mean": self.bwd_bytes / self.bwd_packets if self.bwd_packets else 0.0,
            "iat_mean": iat_mean,
            "iat_std": iat_std,
            "iat_max": self.iat_max,
            # TCP flag counts: metadata for behavioral rules, NOT model features
            "syn_count": self.syn,
            "ack_count": self.ack,
            "rst_count": self.rst,
            "fin_count": self.fin_fwd + self.fin_bwd,
        }


class FlowManager:
    def __init__(self,
                 idle_timeout: float = config.FLOW_IDLE_TIMEOUT_S,
                 active_timeout: float = config.FLOW_ACTIVE_TIMEOUT_S,
                 max_flows: int = config.MAX_ACTIVE_FLOWS,
                 close_grace: float = CLOSE_GRACE_S):
        self.close_grace = close_grace
        self.idle_timeout = idle_timeout
        self.active_timeout = active_timeout
        self.max_flows = max_flows
        self.completed: queue.Queue[dict] = queue.Queue()
        self._flows: dict[tuple, Flow] = {}
        self._lock = threading.Lock()
        self.total_packets = 0
        self.total_completed = 0
        self.total_evicted = 0

    # ---- internals (call with lock held) ----
    def _finish(self, flow: Flow, reason: str) -> None:
        self._flows.pop(flow.key, None)
        self.completed.put(flow.to_record(reason))
        self.total_completed += 1

    # ---- public API ----
    def add_packet(self, p: PacketInfo) -> None:
        key = make_key(p)
        with self._lock:
            self.total_packets += 1
            flow = self._flows.get(key)
            if flow is not None:
                if (flow.closing_ts is not None
                        and p.ts - flow.closing_ts > self.close_grace):
                    self._finish(flow, "tcp_end")
                    flow = None
                elif p.ts - flow.last_ts > self.idle_timeout:
                    self._finish(flow, "idle")
                    flow = None
                elif p.ts - flow.start_ts >= self.active_timeout:
                    self._finish(flow, "active")
                    flow = None
            if flow is None:
                if len(self._flows) >= self.max_flows:
                    stalest = min(self._flows.values(), key=lambda f: f.last_ts)
                    self._finish(stalest, "evicted")
                    self.total_evicted += 1
                flow = Flow(key, p)
                self._flows[key] = flow
            flow.add(p)
            if flow.closing_ts is None and flow.is_tcp_finished():
                flow.closing_ts = p.ts

    def expire(self, now: float) -> int:
        """Finish flows that timed out as of `now`. Returns how many ended."""
        ended = 0
        with self._lock:
            for flow in list(self._flows.values()):
                if (flow.closing_ts is not None
                        and now - flow.closing_ts >= self.close_grace):
                    self._finish(flow, "tcp_end")
                    ended += 1
                elif now - flow.last_ts > self.idle_timeout:
                    self._finish(flow, "idle")
                    ended += 1
                elif now - flow.start_ts >= self.active_timeout:
                    self._finish(flow, "active")
                    ended += 1
        return ended

    def flush_all(self, reason: str = "shutdown") -> None:
        with self._lock:
            for flow in list(self._flows.values()):
                self._finish(flow, "tcp_end" if flow.closing_ts is not None else reason)

    def stats(self) -> dict:
        with self._lock:
            return {"active_flows": len(self._flows),
                    "packets": self.total_packets,
                    "completed": self.total_completed,
                    "evicted": self.total_evicted}
