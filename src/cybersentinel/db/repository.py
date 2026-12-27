"""SQLite storage: recent scored flows + incidents (with Open/Resolved status)."""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path

from cybersentinel import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS flows (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, src_ip TEXT, src_port INTEGER,
  dst_ip TEXT, dst_port INTEGER, proto TEXT, duration REAL, packets INTEGER, bytes INTEGER,
  p_attack REAL, anomaly REAL, behavior REAL, risk REAL, severity TEXT);
CREATE INDEX IF NOT EXISTS idx_flows_ts ON flows(ts);
CREATE TABLE IF NOT EXISTS incidents (
  id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT, src_ip TEXT, dst_ip TEXT, dst_port INTEGER,
  proto TEXT, first_seen REAL, last_seen REAL, count INTEGER, max_risk REAL, severity TEXT,
  p_attack REAL, anomaly REAL, behavior REAL, rule TEXT, reasons TEXT, shap TEXT, features TEXT,
  status TEXT DEFAULT 'Open', resolved_at REAL, first_activity REAL, detected_at REAL);
CREATE INDEX IF NOT EXISTS idx_inc_key ON incidents(key, status);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value REAL);
"""
SEVERITIES = ["Low", "Medium", "High", "Critical"]


class Repository:
    def __init__(self, path: Path | str = config.DB_PATH):
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(path), check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        with self._lock:
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.executescript(SCHEMA)
            cols = {r["name"] for r in self._db.execute("PRAGMA table_info(incidents)")}
            for col in ("first_activity", "detected_at"):          # upgrade databases made by older versions
                if col not in cols:
                    self._db.execute(f"ALTER TABLE incidents ADD COLUMN {col} REAL")

    # ---------------------------------------------------------------- writes
    def save_flows(self, rows: list[tuple]) -> None:
        """rows: (ts, src_ip, src_port, dst_ip, dst_port, proto, duration, packets, bytes,
        p_attack, anomaly, behavior, risk, severity)"""
        if not rows:
            return
        with self._lock, self._db:
            self._db.executemany("INSERT INTO flows (ts,src_ip,src_port,dst_ip,dst_port,proto,duration,"
                                 "packets,bytes,p_attack,anomaly,behavior,risk,severity) "
                                 "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
            self._db.execute("INSERT INTO meta(key,value) VALUES('flows_scored',?) "
                             "ON CONFLICT(key) DO UPDATE SET value=value+excluded.value", (len(rows),))
            self._db.execute("DELETE FROM flows WHERE id <= (SELECT MAX(id) FROM flows) - ?",
                             (config.MAX_STORED_FLOWS,))

    def upsert_incident(self, *, key: str, ts: float, src_ip: str, dst_ip: str, dst_port: int,
                        proto: str, risk: float, severity: str, p_attack: float, anomaly: float,
                        behavior: float, rule: str | None, reasons: list, shap: list,
                        features: dict, activity_start: float | None = None) -> int:
        """Merge repeated alerts (same source/target/rule, within the merge window) into one incident."""
        with self._lock, self._db:
            row = self._db.execute(
                "SELECT id, max_risk FROM incidents WHERE key=? AND status='Open' AND last_seen>=? "
                "ORDER BY id DESC LIMIT 1", (key, ts - config.INCIDENT_MERGE_WINDOW_S)).fetchone()
            if row and activity_start is not None:
                self._db.execute("UPDATE incidents SET first_activity=MIN(COALESCE(first_activity,?),?) WHERE id=?",
                                 (activity_start, activity_start, row["id"]))
            if row:
                if risk > row["max_risk"]:     # keep the evidence of the worst flow
                    self._db.execute(
                        "UPDATE incidents SET last_seen=MAX(last_seen,?), count=count+1, max_risk=?, "
                        "severity=?, p_attack=?, anomaly=?, behavior=?, reasons=?, shap=?, features=? "
                        "WHERE id=?", (ts, risk, severity, p_attack, anomaly, behavior,
                                       json.dumps(reasons), json.dumps(shap), json.dumps(features), row["id"]))
                else:
                    self._db.execute("UPDATE incidents SET last_seen=MAX(last_seen,?), count=count+1 "
                                     "WHERE id=?", (ts, row["id"]))
                return row["id"]
            cur = self._db.execute(
                "INSERT INTO incidents (key,src_ip,dst_ip,dst_port,proto,first_seen,last_seen,count,"
                "max_risk,severity,p_attack,anomaly,behavior,rule,reasons,shap,features,first_activity,detected_at) "
                "VALUES (?,?,?,?,?,?,?,1,?,?,?,?,?,?,?,?,?,?,?)",
                (key, src_ip, dst_ip, dst_port, proto, ts, ts, risk, severity, p_attack, anomaly,
                 behavior, rule, json.dumps(reasons), json.dumps(shap), json.dumps(features),
                 activity_start if activity_start is not None else ts, time.time()))
            return int(cur.lastrowid)

    def open_incident_risk(self, key: str, ts: float) -> float | None:
        """Worst risk so far of the open incident this alert would merge into (None if it would start a new one)."""
        with self._lock:
            row = self._db.execute(
                "SELECT max_risk FROM incidents WHERE key=? AND status='Open' AND last_seen>=? "
                "ORDER BY id DESC LIMIT 1", (key, ts - config.INCIDENT_MERGE_WINDOW_S)).fetchone()
        return row["max_risk"] if row else None

    def set_status(self, incident_id: int, status: str) -> bool:
        with self._lock, self._db:
            cur = self._db.execute(
                "UPDATE incidents SET status=?, resolved_at=? WHERE id=?",
                (status, time.time() if status == "Resolved" else None, incident_id))
            return cur.rowcount > 0

    # ---------------------------------------------------------------- reads
    @staticmethod
    def _incident(row: sqlite3.Row) -> dict:
        d = dict(row)
        for k in ("reasons", "shap", "features"):
            d[k] = json.loads(d[k]) if d[k] else ([] if k != "features" else {})
        return d

    def list_incidents(self, status: str | None = None, severity: str | None = None,
                       limit: int = 100) -> list[dict]:
        q, args = "SELECT * FROM incidents WHERE 1=1", []
        if status:
            q += " AND status=?"; args.append(status)
        if severity:
            q += " AND severity=?"; args.append(severity)
        q += " ORDER BY last_seen DESC, id DESC LIMIT ?"; args.append(limit)
        with self._lock:
            return [self._incident(r) for r in self._db.execute(q, args)]

    def get_incident(self, incident_id: int) -> dict | None:
        with self._lock:
            row = self._db.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
        return self._incident(row) if row else None

    def recent_flows(self, limit: int = 100) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self._db.execute(
                "SELECT * FROM flows ORDER BY id DESC LIMIT ?", (limit,))]

    def stats(self) -> dict:
        with self._lock:
            total = self._db.execute("SELECT value FROM meta WHERE key='flows_scored'").fetchone()
            inc = self._db.execute("SELECT severity, status, COUNT(*) n FROM incidents "
                                   "GROUP BY severity, status").fetchall()
            latest = self._db.execute("SELECT MAX(ts) t FROM flows").fetchone()["t"]
            per_min = []
            if latest:
                per_min = [dict(r) for r in self._db.execute(
                    "SELECT CAST(ts/60 AS INTEGER)*60 AS minute, COUNT(*) AS flows, "
                    "SUM(severity!='Low') AS flagged FROM flows WHERE ts>=? GROUP BY minute "
                    "ORDER BY minute", (latest - 1800,))]
            sev = {r["severity"]: r["n"] for r in self._db.execute(
                "SELECT severity, COUNT(*) n FROM (SELECT severity FROM flows ORDER BY id DESC LIMIT 5000) "
                "GROUP BY severity")}
        open_by = {s: 0 for s in SEVERITIES}
        resolved = 0
        for r in inc:
            if r["status"] == "Open":
                open_by[r["severity"]] = open_by.get(r["severity"], 0) + r["n"]
            else:
                resolved += r["n"]
        return {"flows_scored": int(total["value"]) if total else 0,
                "incidents_open": sum(open_by.values()), "incidents_resolved": resolved,
                "open_by_severity": open_by,
                "recent_flow_severity": {s: sev.get(s, 0) for s in SEVERITIES},
                "flows_per_minute": per_min}
