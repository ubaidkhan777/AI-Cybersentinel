"""CyberSentinel AI dashboard (6 pages). Run:  python scripts\run_dashboard.py"""
import datetime as dt
import io
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import pandas as pd  # noqa: E402
import plotly.express as px  # noqa: E402
import plotly.graph_objects as go  # noqa: E402
import streamlit as st  # noqa: E402

from cybersentinel import config  # noqa: E402
from cybersentinel.dashboard import client, report  # noqa: E402

SEV_ORDER = ["Low", "Medium", "High", "Critical"]
SEV_COLORS = {"Low": "#2e9e5b", "Medium": "#e0a800", "High": "#e8590c", "Critical": "#c92a2a"}
PAGES = ["Overview", "Live Monitor", "Threats", "AI Analysis", "Incidents", "Reports"]

st.set_page_config(page_title="CyberSentinel AI", page_icon="🛡️", layout="wide")


def fmt_t(epoch, fmt="%H:%M:%S"):
    return dt.datetime.fromtimestamp(epoch).strftime(fmt) if epoch else ""


def target(i: dict) -> str:
    """Where an incident points. A scan touches many ports, so naming one would mislead."""
    if i.get("rule") == "port_scan":
        return f"{i['dst_ip']} (many ports)"
    if i.get("rule") == "host_sweep":
        return f"port {i['dst_port']} on many hosts"
    return f"{i['dst_ip']}:{i['dst_port']}"


def alert_delay(i: dict):
    """Seconds between the first suspicious packet and the moment the incident was raised."""
    a, d = i.get("first_activity"), i.get("detected_at")
    if a and d and 0 <= d - a < 3600:
        return d - a
    return None


def sev_style(v):
    return f"background-color:{SEV_COLORS.get(v, '#888')};color:white;font-weight:600"


def flows_frame(rows: list[dict]) -> pd.DataFrame:
    df = pd.DataFrame(rows)
    if df.empty:
        return df
    df["time"] = df["ts"].map(fmt_t)
    df["flow"] = df["src_ip"] + ":" + df["src_port"].astype(str) + " → " + df["dst_ip"] + ":" + df["dst_port"].astype(str)
    return df


# ------------------------------------------------------------------ pages
def page_overview():
    st.title("Overview")
    s = client.get("/stats")
    if s["flows_scored"] == 0:
        st.info("No traffic has been scored yet. Start the backend with capture enabled and use the network.")
    ob = s["open_by_severity"]
    c = st.columns(5)
    c[0].metric("Flows scored", f"{s['flows_scored']:,}")
    c[1].metric("Open incidents", s["incidents_open"])
    c[2].metric("Critical / High open", f"{ob.get('Critical', 0)} / {ob.get('High', 0)}")
    c[3].metric("Medium open", ob.get("Medium", 0))
    c[4].metric("Resolved", s["incidents_resolved"])

    left, right = st.columns([3, 2])
    with left:
        st.subheader("Traffic per minute")
        pm = pd.DataFrame(s["flows_per_minute"])
        if pm.empty:
            st.caption("No data yet.")
        else:
            pm["time"] = pm["minute"].map(lambda m: fmt_t(m, "%H:%M"))
            pm["flagged"] = pm["flagged"].fillna(0)
            pm["normal"] = pm["flows"] - pm["flagged"]
            fig = go.Figure([go.Bar(x=pm["time"], y=pm["normal"], name="Low risk", marker_color=SEV_COLORS["Low"]),
                             go.Bar(x=pm["time"], y=pm["flagged"], name="Medium or above", marker_color=SEV_COLORS["High"])])
            fig.update_layout(barmode="stack", height=320, margin=dict(l=0, r=0, t=10, b=0))
            st.plotly_chart(fig, width="stretch")
    with right:
        st.subheader("Recent flows by severity")
        dist = s["recent_flow_severity"]
        fig = px.bar(x=SEV_ORDER, y=[dist.get(k, 0) for k in SEV_ORDER], color=SEV_ORDER,
                     color_discrete_map=SEV_COLORS, labels={"x": "", "y": "flows"})
        fig.update_layout(height=320, showlegend=False, margin=dict(l=0, r=0, t=10, b=0))
        st.plotly_chart(fig, width="stretch")

    st.subheader("Latest incidents")
    inc = client.get("/incidents", limit=5)
    if not inc:
        st.success("No incidents - nothing suspicious has been detected.")
    else:
        df = pd.DataFrame([{"id": i["id"], "last seen": fmt_t(i["last_seen"]), "severity": i["severity"],
                            "risk": i["max_risk"], "source → target": f"{i['src_ip']} → {target(i)}",
                            "flows": i["count"], "detected by": i["rule"] or "ml-model", "status": i["status"]}
                           for i in inc])
        st.dataframe(df.style.map(sev_style, subset=["severity"]), hide_index=True, width="stretch")


def page_live():
    st.title("Live Monitor")
    c = st.columns([1, 1, 2])
    min_sev = c[0].selectbox("Show", ["All flows", "Medium and above", "High and above"])
    n = c[1].slider("Rows", 20, 500, 100, step=20)
    c[2].caption("Refreshes every 3 seconds. Each row is one finished flow (a conversation between two endpoints).")

    @st.fragment(run_every=3)
    def live():
        df = flows_frame(client.get("/flows/recent", limit=n))
        if df.empty:
            st.info("Waiting for flows...")
            return
        keep = {"All flows": SEV_ORDER, "Medium and above": SEV_ORDER[1:], "High and above": SEV_ORDER[2:]}[min_sev]
        df = df[df["severity"].isin(keep)]
        st.caption(f"{len(df)} flows shown")
        fig = px.scatter(df.iloc[::-1], x="time", y="risk", color="severity", color_discrete_map=SEV_COLORS,
                         category_orders={"severity": SEV_ORDER}, hover_data=["flow", "p_attack", "anomaly"])
        fig.update_layout(height=260, margin=dict(l=0, r=0, t=10, b=0), yaxis_range=[0, 100])
        st.plotly_chart(fig, width="stretch")
        view = df[["time", "flow", "proto", "packets", "bytes", "p_attack", "anomaly", "behavior", "risk", "severity"]]
        st.dataframe(view.style.map(sev_style, subset=["severity"]), hide_index=True, width="stretch",
                     column_config={"p_attack": st.column_config.NumberColumn("P(attack)", format="%.2f"),
                                    "anomaly": st.column_config.NumberColumn("anomaly", format="%.2f"),
                                    "behavior": st.column_config.NumberColumn("behavior", format="%.2f"),
                                    "risk": st.column_config.ProgressColumn("risk", min_value=0, max_value=100, format="%.0f")})
    live()


def page_threats():
    st.title("Threats")
    inc = client.get("/incidents", limit=1000)
    if not inc:
        st.success("No incidents recorded yet.")
        return
    df = pd.DataFrame(inc)
    df["rule"] = df["rule"].fillna("ml-model")
    a, b = st.columns(2)
    with a:
        st.subheader("Most active sources")
        top = df.groupby("src_ip").agg(flows=("count", "sum"), worst_risk=("max_risk", "max")).sort_values("flows", ascending=False).head(10)
        fig = px.bar(top.reset_index(), x="flows", y="src_ip", orientation="h", color="worst_risk",
                     color_continuous_scale="OrRd", range_color=[40, 100])
        fig.update_layout(height=340, yaxis=dict(autorange="reversed"), margin=dict(l=0, r=0, t=10, b=0))
        st.plotly_chart(fig, width="stretch")
    with b:
        st.subheader("How threats were detected")
        by_rule = df.groupby("rule")["id"].count().reset_index(name="incidents")
        fig = px.pie(by_rule, names="rule", values="incidents", hole=0.45)
        fig.update_layout(height=340, margin=dict(l=0, r=0, t=10, b=0))
        st.plotly_chart(fig, width="stretch")
    st.subheader("Incident timeline")
    df["first"] = df["first_seen"].map(lambda t: dt.datetime.fromtimestamp(t))
    fig = px.scatter(df, x="first", y="max_risk", size="count", color="severity", color_discrete_map=SEV_COLORS,
                     category_orders={"severity": SEV_ORDER}, hover_data=["src_ip", "dst_ip", "rule"], size_max=40)
    fig.update_layout(height=320, yaxis_range=[0, 105], margin=dict(l=0, r=0, t=10, b=0))
    st.plotly_chart(fig, width="stretch")


def page_ai():
    st.title("AI Analysis")
    try:
        m = client.get("/model/metrics")
    except client.ApiError as exc:
        st.warning(f"{exc}")
        return
    split = m.get("split", {})
    st.caption(f"Evaluated on {split.get('test_rows', 0):,} held-out flows (last {int((1 - split.get('train_frac', .7) - split.get('embargo', .02)) * 100)}% "
               f"of each attack type's time order within each capture day; trained on {split.get('train_rows', 0):,}).")
    t1, t2, t3, t4 = st.tabs(["Performance", "Per attack type", "Features", "How scoring works"])
    with t1:
        rows = []
        for name, key in (("Random Forest", "random_forest"), ("Isolation Forest", "isolation_forest"),
                          ("XGBoost (comparison)", "xgboost_comparison")):
            if key in m:
                x = m[key]
                rows.append({"model": name, "accuracy": x["accuracy"], "precision": x["precision"], "recall": x["recall"],
                             "F1": x["f1"], "false-positive rate": x["false_positive_rate"], "ROC-AUC": x["roc_auc"]})
        st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")
        cm = m["random_forest"]["confusion_matrix"]
        z = [[cm["tn"], cm["fp"]], [cm["fn"], cm["tp"]]]
        fig = go.Figure(go.Heatmap(z=z, x=["Predicted benign", "Predicted attack"], y=["Actually benign", "Actually attack"],
                                   text=[[f"{v:,}" for v in r] for r in z], texttemplate="%{text}", colorscale="Blues", showscale=False))
        fig.update_layout(title="Random Forest confusion matrix", height=330, yaxis=dict(autorange="reversed"), margin=dict(t=40, b=0))
        st.plotly_chart(fig, width="stretch")
    with t2:
        pl = {r["label"]: r for r in m["random_forest"]["per_label"]}
        il = {r["label"]: r for r in m["isolation_forest"]["per_label"]}
        data = [{"attack type": k, "Random Forest": v["rate"], "Isolation Forest": il[k]["rate"], "test flows": v["n_test"]}
                for k, v in pl.items() if k != "BENIGN"]
        df = pd.DataFrame(data).sort_values("Random Forest")
        fig = px.bar(df, y="attack type", x=["Random Forest", "Isolation Forest"], orientation="h", barmode="group",
                     hover_data=["test flows"], labels={"value": "share of attack flows detected (recall)"})
        fig.update_layout(height=520, xaxis_range=[0, 1], margin=dict(l=0, r=0, t=10, b=0), legend_title="")
        st.plotly_chart(fig, width="stretch")
        st.warning("Web attacks, Bot and Infiltration are detected poorly: flow statistics cannot see HTTP content or "
                   "slow, stealthy behavior. Port scans rely mainly on the behavioral rule. Classes with very few test "
                   "flows (Heartbleed, SQL injection, Infiltration) give noisy percentages.")
    with t3:
        imp = pd.Series(m["random_forest"]["feature_importance"]).sort_values()
        fig = px.bar(x=imp.values, y=imp.index, orientation="h", labels={"x": "importance", "y": ""})
        fig.update_layout(height=420, margin=dict(l=0, r=0, t=10, b=0))
        st.plotly_chart(fig, width="stretch")
    with t4:
        st.markdown(f"""
**Risk score** = 100 × ( **{config.W_CLASSIFIER}** × P + **{config.W_ANOMALY}** × A + **{config.W_BEHAVIOR}** × B )

- **P**: Random Forest probability that the flow is an attack (trained on CICIDS2017).
- **A**: Isolation Forest anomaly score, 0-1 (trained on benign traffic only; flags traffic unlike the baseline).
- **B**: behavioral rules over a {int(config.BEHAVIOR_WINDOW_S)}-second window per source (port scan, host sweep, connection flood).
- If B ≥ {config.B_FLOOR_THRESHOLD}, the score is raised to at least {int(config.B_FLOOR_SCORE)} (High): strong multi-flow evidence.
""")
        st.table(pd.DataFrame({"severity": [n for _, n in config.SEVERITY_BANDS],
                               "risk from": [t for t, _ in config.SEVERITY_BANDS]}))


def page_incidents():
    st.title("Incidents")
    c = st.columns([1, 2])
    status = c[0].selectbox("Status", ["Open", "Resolved", "All"])
    sev = c[1].multiselect("Severity", SEV_ORDER, default=SEV_ORDER[1:])
    inc = client.get("/incidents", status=None if status == "All" else status, limit=500)
    inc = [i for i in inc if i["severity"] in sev]
    if not inc:
        st.success("No incidents match these filters.")
        return
    st.dataframe(pd.DataFrame([{"id": i["id"], "last seen": fmt_t(i["last_seen"]), "severity": i["severity"], "risk": i["max_risk"],
                                "source → target": f"{i['src_ip']} → {target(i)}", "flows": i["count"],
                                "detected by": i["rule"] or "ml-model", "status": i["status"]} for i in inc]
                               ).style.map(sev_style, subset=["severity"]), hide_index=True, width="stretch")
    st.divider()
    labels = {f"#{i['id']}  [{i['severity']}]  {i['src_ip']} → {target(i)}": i["id"] for i in inc}
    chosen = st.selectbox("Inspect incident", list(labels))
    i = client.get(f"/incidents/{labels[chosen]}")

    h = st.columns([2, 1, 1, 1])
    h[0].markdown(f"### Incident #{i['id']} &nbsp; <span style='background:{SEV_COLORS[i['severity']]};color:white;padding:2px 10px;border-radius:12px'>{i['severity']}</span>", unsafe_allow_html=True)
    h[1].metric("Risk", i["max_risk"])
    h[2].metric("Flows", i["count"])
    h[3].metric("Status", i["status"])
    st.caption(f"{i['src_ip']} → {target(i)} ({i['proto']}) · first seen {fmt_t(i['first_seen'], '%H:%M:%S')} · last seen {fmt_t(i['last_seen'], '%H:%M:%S')}")

    delay = alert_delay(i)
    if delay is not None:
        st.caption(f"⏱ Raised {delay:.0f} s after the first suspicious packet")
    a, b, c3 = st.columns(3)
    a.caption("Random Forest P(attack)"); a.progress(min(max(i["p_attack"], 0.0), 1.0), text=f"{i['p_attack']:.2f}")
    b.caption("Isolation Forest anomaly"); b.progress(min(max(i["anomaly"], 0.0), 1.0), text=f"{i['anomaly']:.2f}")
    c3.caption("Behavior rule score"); c3.progress(min(max(i["behavior"], 0.0), 1.0), text=f"{i['behavior']:.2f}")

    st.subheader("Why was this flagged?")
    for r in i["reasons"] or ["No detailed reasons recorded."]:
        st.markdown(f"- {r}")
    if i["shap"]:
        sh = pd.DataFrame(i["shap"])
        fig = go.Figure(go.Bar(x=sh["shap"], y=[f"{f} = {v:.4g}" for f, v in zip(sh["feature"], sh["value"])], orientation="h",
                               marker_color=[SEV_COLORS["High"] if v > 0 else SEV_COLORS["Low"] for v in sh["shap"]]))
        fig.update_layout(title="SHAP: feature influence on the Random Forest (red = toward attack)", height=260,
                          yaxis=dict(autorange="reversed"), margin=dict(l=0, r=0, t=40, b=0))
        st.plotly_chart(fig, width="stretch")
    with st.expander("Flow features of the worst flow"):
        st.json(i["features"])

    if i["status"] == "Open":
        if st.button("Mark as resolved", type="primary"):
            client.set_status(i["id"], "Resolved")
            st.rerun()
    elif st.button("Reopen"):
        client.set_status(i["id"], "Open")
        st.rerun()


def page_reports():
    st.title("Reports")
    scope = st.radio("Include", ["All incidents", "Open only", "Resolved only"], horizontal=True)
    inc = client.get("/incidents", status={"All incidents": None, "Open only": "Open", "Resolved only": "Resolved"}[scope], limit=1000)
    stats = client.get("/stats")
    try:
        metrics = client.get("/model/metrics")
    except client.ApiError:
        metrics = None
    c = st.columns(3)
    c[0].metric("Incidents in report", len(inc))
    c[1].metric("Flows scored", f"{stats['flows_scored']:,}")
    c[2].metric("Open now", stats["incidents_open"])
    d = st.columns(3)
    d[0].download_button("Download incidents (CSV)", report.incidents_csv(inc), "cybersentinel_incidents.csv", "text/csv")
    d[1].download_button("Download full report (HTML)", report.build_html_report(stats, inc, metrics),
                         "cybersentinel_report.html", "text/html")
    if metrics:
        d[2].download_button("Download model metrics (JSON)", json.dumps(metrics, indent=2), "model_metrics.json", "application/json")
    st.subheader("Preview")
    if inc:
        st.dataframe(pd.read_csv(io.StringIO(report.incidents_csv(inc))), hide_index=True, width="stretch")
    else:
        st.caption("No incidents to include.")


# ------------------------------------------------------------------ main
st.sidebar.title("🛡️ CyberSentinel AI")
page = st.sidebar.radio("Page", PAGES, label_visibility="collapsed")
try:
    health = client.get("/health")
except client.ApiError as exc:
    st.error(f"{exc}. Start the backend first:  `python scripts\\run_api.py --iface \"Wi-Fi\"`")
    st.stop()
if health.get("capture_running"):
    st.sidebar.success(f"Capturing on {health['interface']}")
elif health.get("capture_error"):
    st.sidebar.error("Capture failed: run the backend as Administrator with Npcap installed.")
    st.sidebar.caption(health["capture_error"])
else:
    st.sidebar.info("Capture is off (showing stored data).")
{"Overview": page_overview, "Live Monitor": page_live, "Threats": page_threats, "AI Analysis": page_ai,
 "Incidents": page_incidents, "Reports": page_reports}[page]()
