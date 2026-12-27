"""Exports for the Reports page: incidents CSV and a self-contained HTML report."""
from __future__ import annotations

import csv
import datetime as dt
import html
import io

COLUMNS = ["id", "first_seen", "last_seen", "src_ip", "dst_ip", "dst_port", "proto", "severity",
           "max_risk", "flows", "rule", "status", "seconds_to_alert", "reasons"]


def _t(epoch) -> str:
    return dt.datetime.fromtimestamp(epoch).strftime("%Y-%m-%d %H:%M:%S") if epoch else ""


def _delay(i: dict):
    a, d = i.get("first_activity"), i.get("detected_at")
    return round(d - a, 1) if a and d and 0 <= d - a < 3600 else ""


def incidents_csv(incidents: list[dict]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(COLUMNS)
    for i in incidents:
        w.writerow([i["id"], _t(i["first_seen"]), _t(i["last_seen"]), i["src_ip"], i["dst_ip"],
                    i["dst_port"], i["proto"], i["severity"], i["max_risk"], i["count"],
                    i["rule"] or "ml-model", i["status"], _delay(i), " | ".join(i.get("reasons", []))])
    return buf.getvalue()


def build_html_report(stats: dict, incidents: list[dict], metrics: dict | None) -> str:
    e = html.escape
    rows = "".join(
        f"<tr><td>{i['id']}</td><td>{e(_t(i['first_seen']))}</td><td>{e(i['severity'])}</td>"
        f"<td>{i['max_risk']}</td><td>{e(i['src_ip'])} &rarr; {e(i['dst_ip'])}:{i['dst_port']}</td>"
        f"<td>{i['count']}</td><td>{e(i['rule'] or 'ml-model')}</td><td>{e(i['status'])}</td>"
        f"<td>{e('; '.join(i.get('reasons', [])[:3]))}</td></tr>" for i in incidents[:100])
    model_rows = ""
    if metrics:
        for name, key in (("Random Forest", "random_forest"), ("Isolation Forest", "isolation_forest"),
                          ("XGBoost (comparison)", "xgboost_comparison")):
            m = metrics.get(key)
            if m:
                model_rows += (f"<tr><td>{name}</td><td>{m['accuracy']:.4f}</td><td>{m['precision']:.4f}</td>"
                               f"<td>{m['recall']:.4f}</td><td>{m['f1']:.4f}</td>"
                               f"<td>{m['false_positive_rate']:.4f}</td><td>{m['roc_auc']:.4f}</td></tr>")
    sev = stats.get("open_by_severity", {})
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>CyberSentinel AI report</title>
<style>body{{font-family:Segoe UI,Arial,sans-serif;margin:2rem;color:#222}}table{{border-collapse:collapse;
width:100%;margin:1rem 0}}td,th{{border:1px solid #ccc;padding:6px 8px;font-size:13px;text-align:left}}
th{{background:#f0f2f6}}h1{{margin-bottom:0}}.kpi span{{display:inline-block;margin-right:2rem}}</style></head><body>
<h1>CyberSentinel AI - Security report</h1><p>Generated {e(dt.datetime.now().strftime('%Y-%m-%d %H:%M'))}</p>
<h2>Summary</h2><p class="kpi"><span><b>{stats.get('flows_scored', 0)}</b> flows scored</span>
<span><b>{stats.get('incidents_open', 0)}</b> open incidents</span>
<span><b>{stats.get('incidents_resolved', 0)}</b> resolved</span></p>
<p>Open by severity: Critical {sev.get('Critical', 0)}, High {sev.get('High', 0)}, Medium {sev.get('Medium', 0)}, Low {sev.get('Low', 0)}</p>
<h2>Incidents</h2><table><tr><th>ID</th><th>First seen</th><th>Severity</th><th>Risk</th><th>Source &rarr; target</th>
<th>Flows</th><th>Detected by</th><th>Status</th><th>Seconds to alert</th><th>Why</th></tr>{rows or '<tr><td colspan=10>No incidents</td></tr>'}</table>
<h2>Model performance (held-out CICIDS2017 test split)</h2><table><tr><th>Model</th><th>Accuracy</th><th>Precision</th>
<th>Recall</th><th>F1</th><th>False-positive rate</th><th>ROC-AUC</th></tr>{model_rows or '<tr><td colspan=7>Metrics not available</td></tr>'}</table>
<p><i>Limitations: flow-level features cannot see application-layer content, so web attacks (XSS, SQL injection),
botnet and infiltration traffic are detected poorly. Test attacks come from the same campaigns as training data, so
scores are optimistic for brand-new attacks.</i></p></body></html>"""
