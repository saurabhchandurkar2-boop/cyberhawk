"""Dashboard aggregates, all computed from the scanned flows."""
import pandas as pd

from .intel import SEVERITY_ORDER

SEVERITIES = list(SEVERITY_ORDER)
# ATT&CK tactic for each detector class, in attack-chain order
TACTICS = [("Discovery", "port_scan"), ("Credential Access", "brute_force"),
           ("Command and Control", "botnet_beacon"), ("Exfiltration", "data_exfiltration"), ("Impact", "dos")]


def build(alerts, incidents, bins=30):
    severity = {(i["source"], i["type"]): i["severity"] for i in incidents}
    sev = pd.Series([severity[k] for k in zip(alerts.src_ip, alerts.predicted)], index=alerts.index, dtype=object)

    timeline = {"start": "", "end": "", "series": {}}
    when = pd.to_datetime(alerts.timestamp, errors="coerce", format="mixed", utc=True)
    if when.notna().any():
        start, end = when.min(), when.max()
        width = max((end - start).total_seconds(), 1) / bins
        slot = ((when - start).dt.total_seconds() // width).clip(upper=bins - 1)
        timeline = {"start": start.strftime("%d %b %H:%M"), "end": end.strftime("%d %b %H:%M"),
                    "series": {s: [int(((slot == b) & (sev == s)).sum()) for b in range(bins)] for s in SEVERITIES}}

    assets = {}
    for inc in incidents:
        for ip, role in [(inc["source"], "source")] + [(t, "target") for t in inc["targets"]]:
            if ip == "unknown":
                continue
            a = assets.setdefault(ip, {"ip": ip, "risk": 0, "severity": "Low", "as_source": 0, "as_target": 0})
            a["as_" + role] += 1
            a["risk"] = max(a["risk"], inc["risk"])
            if SEVERITY_ORDER[inc["severity"]] < SEVERITY_ORDER[a["severity"]]:
                a["severity"] = inc["severity"]
    ranked = sorted(assets.values(),
                    key=lambda a: (SEVERITY_ORDER[a["severity"]], -a["risk"], -a["as_source"] - a["as_target"]))

    tactics = [{"name": name, "incidents": sum(i["type"] == kind for i in incidents),
                "flows": int((alerts.predicted == kind).sum())} for name, kind in TACTICS]
    return {"timeline": timeline, "assets": ranked[:200], "tactics": tactics}
