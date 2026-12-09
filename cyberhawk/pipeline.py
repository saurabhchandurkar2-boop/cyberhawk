"""Flows in, incidents out."""
from . import overview
from .intel import SEVERITY_ORDER, THREATS


def analyse(detector, df):
    df = detector.prepare(df)
    pred = detector.predict(df)
    flows = df.reset_index(drop=True).join(pred.rename(columns={"label": "predicted"}))
    alerts = flows[flows.predicted != "benign"]
    incidents = []
    for (src, kind), g in alerts.groupby(["src_ip", "predicted"], sort=False):
        info = THREATS[kind]
        worst = g.sort_values(["risk", "confidence"], ascending=False).head(1)
        # one or two odd flows are weak evidence: do not let them top the queue
        severity = info["severity"]
        if len(g) < 3 and SEVERITY_ORDER[severity] < SEVERITY_ORDER["Medium"]:
            severity = "Medium"
        incidents.append({
            "source": src, "type": kind, "name": info["name"], "severity": severity,
            "mitre": info["mitre"], "flows": int(len(g)), "risk": int(g.risk.max()),
            "confidence": None if kind == "unknown_anomaly" else round(float(g.confidence.mean()), 3),
            "targets": sorted(g.dst_ip.unique())[:5], "ports": int(g.dst_port.nunique()),
            "bytes_sent": int(g.fwd_bytes.sum()), "first_seen": g.timestamp.min(), "last_seen": g.timestamp.max(),
            "evidence": detector.explain(worst, [kind])[0],
        })
    incidents.sort(key=lambda i: (SEVERITY_ORDER[i["severity"]], -i["flows"]))
    for n, inc in enumerate(incidents, 1):
        inc["id"] = n
        inc["status"] = "New"
    summary = {
        "flows": int(len(flows)), "alerts": int(len(alerts)), "incidents": len(incidents),
        "by_class": {k: int(v) for k, v in flows.predicted.value_counts().items()},
    }
    return {"summary": summary, "incidents": incidents, **overview.build(alerts, incidents)}
