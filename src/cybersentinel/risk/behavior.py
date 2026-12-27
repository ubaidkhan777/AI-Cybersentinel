"""Rolling-window behavioral rules per source IP (catches what single flows cannot).

Per-flow models see a port-scan probe as one tiny harmless-looking flow. These rules look at
what one source did over the last BEHAVIOR_WINDOW_S seconds:
  port_scan        many distinct ports probed on ONE host with tiny flows
  host_sweep       one port probed on MANY hosts with tiny flows
  connection_flood very many flows to the same host:port
Score B is 0 below a rule's start count, 0.3 at it, rising to 1.0 at its full-score count.
Note: flows are reported when they finish (idle timeout 15 s), so alerts lag the start of a scan.
"""
from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass

from cybersentinel import config


@dataclass(slots=True)
class BehaviorResult:
    score: float
    rule: str | None
    detail: str
    since: float | None = None     # packet time of the earliest probe/flow that counts toward the rule


def _ramp(x: int, lo: int, hi: int) -> float:
    if x < lo:
        return 0.0
    return min(1.0, 0.3 + 0.7 * (x - lo) / max(hi - lo, 1))


class BehaviorTracker:
    def __init__(self, window: float = config.BEHAVIOR_WINDOW_S, vscan=config.VSCAN,
                 hsweep=config.HSWEEP, flood=config.FLOOD, max_entries: int = 3000):
        self.window, self.vscan, self.hsweep, self.flood = window, vscan, hsweep, flood
        self._hist: dict[str, deque] = defaultdict(lambda: deque(maxlen=max_entries))
        self._updates = 0

    def update(self, r: dict) -> BehaviorResult:
        src, dst, dport, t = r["src_ip"], r["dst_ip"], r["dst_port"], r["end_ts"]
        small = (r["fwd_packets"] + r["bwd_packets"]) <= 4 and (r["fwd_bytes"] + r["bwd_bytes"]) <= 200
        h = self._hist[src]
        h.append((t, dst, dport, small, r.get("start_ts", t)))
        cutoff = t - self.window
        while h and h[0][0] < cutoff:
            h.popleft()

        ports, hosts, same = set(), set(), 0
        since_p = since_h = since_f = None
        for _, d, p, sm, t0 in h:
            if sm and d == dst:
                ports.add(p)
                since_p = t0 if since_p is None else min(since_p, t0)
            if sm and p == dport:
                hosts.add(d)
                since_h = t0 if since_h is None else min(since_h, t0)
            if d == dst and p == dport:
                same += 1
                since_f = t0 if since_f is None else min(since_f, t0)

        w = f"{self.window:.0f}s"
        options = [
            (_ramp(len(ports), *self.vscan), "port_scan",
             f"Port scan: {len(ports)} distinct ports probed on {dst} within {w}", since_p),
            (_ramp(len(hosts), *self.hsweep), "host_sweep",
             f"Host sweep: port {dport} probed on {len(hosts)} hosts within {w}", since_h),
            (_ramp(same, *self.flood), "connection_flood",
             f"Connection flood: {same} flows to {dst}:{dport} within {w}", since_f),
        ]
        score, rule, detail, since = max(options, key=lambda o: o[0])

        self._updates += 1
        if self._updates % 2000 == 0:                      # forget sources that went quiet
            for ip in [k for k, v in self._hist.items() if not v or v[-1][0] < cutoff]:
                del self._hist[ip]
        return BehaviorResult(score, rule, detail, since) if score > 0 else BehaviorResult(0.0, None, "")
