"""Flows in, incidents out."""
from . import overview
from .intel import SEVERITY_ORDER, THREATS

MAX_INCIDENTS = 1000  # kept and shown; the rest are counted
MAX_EXPLAINED = 300   # explanations are the slow part, so only the highest-priority incidents get one


def analyse(detector, df):
    df = detector.prepare(df)
    pred = detector.predict(df)
    flows = df.reset_index(drop=True).join(pred.rename(columns={"label": "predicted"}))
    alerts = flows[flows.predicted != "benign"].copy()
    summary = {"flows": int(len(flows)), "alerts": int(len(alerts)),
               "by_class": {k: int(v) for k, v in flows.predicted.value_counts().items()}}
    incidents = []
    if len(alerts):
        alerts["_rank"] = alerts["risk"] * 2 + alerts["confidence"]  # risk first, confidence breaks ties
        groups = alerts.groupby(["src_ip", "predicted"], sort=False)
        table = groups.agg(n=("risk", "size"), risk=("risk", "max"), confidence=("confidence", "mean"),
                           ports=("dst_port", "nunique"), sent=("fwd_bytes", "sum"),
                           first=("timestamp", "min"), last=("timestamp", "max"), worst=("_rank", "idxmax"))
        table["targets"] = groups["dst_ip"].agg(lambda s: sorted(s.unique())[:5])
        for (src, kind), r in table.iterrows():
            info, count = THREATS[kind], int(r["n"])
            severity = info["severity"]
            # one or two odd flows are weak evidence: do not let them top the queue
            if count < 3 and SEVERITY_ORDER[severity] < SEVERITY_ORDER["Medium"]:
                severity = "Medium"
            incidents.append({
                "source": src, "type": kind, "name": info["name"], "severity": severity,
                "mitre": info["mitre"], "flows": count, "risk": int(r["risk"]),
                "confidence": None if kind == "unknown_anomaly" else round(float(r["confidence"]), 3),
                "targets": r["targets"], "ports": int(r["ports"]), "bytes_sent": int(r["sent"]),
                "first_seen": r["first"], "last_seen": r["last"], "_worst": r["worst"],
            })
        incidents.sort(key=lambda i: (SEVERITY_ORDER[i["severity"]], -i["flows"]))
        for n, inc in enumerate(incidents, 1):
            inc.update(id=n, status="New", evidence=[], explained=False)
        top = incidents[:MAX_EXPLAINED]
        for inc, evidence in zip(top, detector.explain(flows.loc[[i["_worst"] for i in top]],
                                                       [i["type"] for i in top])):  # one batch, not one call each
            inc.update(evidence=evidence, explained=True)
    extra = overview.build(alerts, incidents)  # uses every incident, before the list is trimmed
    for inc in incidents:
        del inc["_worst"]
    summary["incidents"] = len(incidents)
    if len(incidents) > MAX_INCIDENTS:
        summary["incidents_kept"] = MAX_INCIDENTS
        incidents = incidents[:MAX_INCIDENTS]
    return {"summary": summary, "incidents": incidents, **extra}
