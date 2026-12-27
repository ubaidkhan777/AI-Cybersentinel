"""Wires everything together: capture -> flows -> models -> behavior -> risk -> SQLite."""
from __future__ import annotations

import logging
import queue
import threading

import numpy as np

from cybersentinel import config
from cybersentinel.db.repository import Repository
from cybersentinel.flow.features import FEATURE_NAMES
from cybersentinel.flow.flow_manager import FlowManager
from cybersentinel.ml.inference import Detector
from cybersentinel.risk.behavior import BehaviorTracker
from cybersentinel.risk.explain import RFExplainer
from cybersentinel.risk.risk_engine import compute_risk

log = logging.getLogger("cybersentinel")


class DetectionPipeline:
    def __init__(self, detector: Detector, repo: Repository, iface: str | None = None,
                 capture: bool = True):
        self.detector, self.repo, self.iface, self.capture = detector, repo, iface, capture
        self.manager = FlowManager()
        self.tracker = BehaviorTracker()
        self.explainer = RFExplainer(detector.rf)
        self.engine = None
        self.capture_error: str | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # ------------------------------------------------------------ core step
    def process(self, records: list[dict]) -> list[dict]:
        """Score a batch of finished flow records, store them, raise incidents. Returns results."""
        if not records:
            return []
        scores = self.detector.score(records)
        out, rows = [], []
        for rec, s in zip(records, scores):
            beh = self.tracker.update(rec)
            risk = compute_risk(s["p_attack"], s["anomaly"], beh)
            features = {f: float(rec[f]) for f in FEATURE_NAMES}
            key = f"{rec['src_ip']}|{rec['dst_ip']}|{beh.rule or 'ml'}"
            shap = []
            if risk.severity != "Low":
                # SHAP is slow (~25 ms); a 1000-port scan makes ~1000 flows for ONE incident, so only
                # explain a flow when it starts an incident or beats the incident's worst risk so far.
                worst = self.repo.open_incident_risk(key, rec["end_ts"])
                if worst is None or risk.risk > worst:
                    shap = self.explainer.explain(np.array(list(features.values()), dtype=np.float32))
                    for item in [i for i in shap if i["shap"] > 0.01][:2]:   # only what pushed toward attack
                        risk.reasons.append(f"{item['feature']} = {item['value']:.4g} raised the attack "
                                            f"probability ({item['shap']:+.2f})")
            rows.append((rec["end_ts"], rec["src_ip"], rec["src_port"], rec["dst_ip"], rec["dst_port"],
                         rec["proto"], rec["duration"], rec["fwd_packets"] + rec["bwd_packets"],
                         rec["fwd_bytes"] + rec["bwd_bytes"], s["p_attack"], s["anomaly"],
                         beh.score, risk.risk, risk.severity))
            incident_id = None
            if risk.severity != "Low":
                incident_id = self.repo.upsert_incident(
                    key=key, ts=rec["end_ts"],
                    src_ip=rec["src_ip"], dst_ip=rec["dst_ip"], dst_port=rec["dst_port"],
                    proto=rec["proto"], risk=risk.risk, severity=risk.severity,
                    p_attack=s["p_attack"], anomaly=s["anomaly"], behavior=beh.score,
                    rule=beh.rule, reasons=risk.reasons, shap=shap, features=features,
                    activity_start=beh.since if beh.since is not None else rec.get("start_ts", rec["end_ts"]))
            out.append({"record": rec, "scores": s, "behavior": beh, "risk": risk,
                        "incident_id": incident_id})
        self.repo.save_flows(rows)
        return out

    # ------------------------------------------------------------ live loop
    def _run(self) -> None:
        while not self._stop.is_set():
            batch = []
            try:
                batch.append(self.manager.completed.get(timeout=0.5))
            except queue.Empty:
                continue
            while len(batch) < 500:
                try:
                    batch.append(self.manager.completed.get_nowait())
                except queue.Empty:
                    break
            try:
                self.process(batch)
            except Exception:
                log.exception("failed to process a batch of flows")

    def start(self) -> None:
        self._stop.clear()
        if self.capture:
            try:
                from cybersentinel.capture.sniffer import CaptureEngine
                self.engine = CaptureEngine(self.manager, iface=self.iface)
                self.engine.start()
            except Exception as exc:       # e.g. not Administrator, Npcap missing
                self.engine = None
                self.capture_error = f"{type(exc).__name__}: {exc}"
                log.error("capture could not start: %s", self.capture_error)
        self._thread = threading.Thread(target=self._run, name="pipeline", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self.engine:
            self.engine.stop()
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
        rest = []
        while not self.manager.completed.empty():
            rest.append(self.manager.completed.get_nowait())
        self.process(rest)

    def status(self) -> dict:
        return {"capture_enabled": self.capture,
                "capture_running": bool(self.engine and self.engine._sniffer.running),
                "capture_error": self.capture_error, "interface": self.iface or "default",
                "dropped_packets": self.engine.dropped if self.engine else 0,
                "active_flows": self.manager.stats()["active_flows"],
                "shap_error": self.explainer.error}
