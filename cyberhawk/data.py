"""Network-flow schema, synthetic traffic generator and CSV loaders."""
import ipaddress

import numpy as np
import pandas as pd

RAW = ["duration_s", "fwd_packets", "bwd_packets", "fwd_bytes", "bwd_bytes",
       "syn_count", "ack_count", "rst_count", "dst_port"]
META = ["timestamp", "src_ip", "dst_ip"]
OWN_COLUMNS = ["predicted", "risk", "confidence", "anomaly_score", "is_anomaly",
               "src_flows_5m", "service_flows_5m", "src_ports_5m", "timing_variation"]
CLASSES = ["benign", "port_scan", "brute_force", "dos", "botnet_beacon", "data_exfiltration"]


def _ln(rng, median, sigma, n):
    return rng.lognormal(np.log(median), sigma, n)


def _block(rng, label, n):
    """Statistical shape of one traffic class. Numbers only: no packets are ever sent."""
    c = rng.choice
    if label == "benign":
        dur, fp = _ln(rng, 2.0, 1.6, n), _ln(rng, 12, 1.1, n)
        bp = fp * _ln(rng, 1.1, .5, n)
        fb, bb = fp * _ln(rng, 180, .9, n), bp * _ln(rng, 600, 1.0, n)
        syn, ack, rst = c([0, 1, 2], n, p=[.15, .8, .05]), fp + bp * .8, c([0, 1], n, p=[.94, .06])
        port = c([80, 443, 53, 22, 25, 3389, 8080, 5432], n, p=[.2, .45, .15, .05, .04, .03, .05, .03])
    elif label == "port_scan":
        dur, fp = _ln(rng, .02, 1.5, n), c([1, 2, 3], n, p=[.7, .2, .1])
        bp = c([0, 1], n, p=[.35, .65])
        fb, bb = fp * rng.uniform(40, 70, n), bp * rng.uniform(40, 60, n)
        syn, ack, rst = fp, c([0, 1], n, p=[.85, .15]), bp * c([0, 1], n, p=[.2, .8])
        port = rng.integers(1, 10000, n)
    elif label == "brute_force":
        dur, fp = _ln(rng, 3.0, .7, n), _ln(rng, 18, .4, n)
        bp = fp * _ln(rng, .9, .2, n)
        fb, bb = fp * _ln(rng, 95, .3, n), bp * _ln(rng, 130, .3, n)
        syn, ack, rst = np.ones(n), fp + bp - 1, c([0, 1], n, p=[.55, .45])
        port = c([22, 21, 3389, 443], n, p=[.55, .1, .25, .1])
    elif label == "dos":
        dur, fp = _ln(rng, 8, 1.2, n), _ln(rng, 900, 1.2, n)
        bp = fp * rng.uniform(0, .25, n)
        fb, bb = fp * _ln(rng, 90, .8, n), bp * _ln(rng, 80, .6, n)
        syn, ack, rst = fp * rng.uniform(.2, 1, n), bp, c([0, 1, 5], n, p=[.7, .2, .1])
        port = c([80, 443, 53], n, p=[.55, .4, .05])
    elif label == "botnet_beacon":
        dur, fp = _ln(rng, 1.0, .35, n), _ln(rng, 6, .2, n)
        bp = _ln(rng, 5, .2, n)
        fb, bb = fp * _ln(rng, 105, .15, n), bp * _ln(rng, 120, .2, n)
        syn, ack, rst = np.ones(n), fp + bp - 1, np.zeros(n)
        port = c([443, 8080, 4444, 6667, 80], n, p=[.35, .2, .2, .15, .1])
    else:  # data_exfiltration
        dur, fp = _ln(rng, 60, 1.0, n), _ln(rng, 2500, .9, n)
        bp = fp * rng.uniform(.2, .6, n)
        fb, bb = fp * _ln(rng, 1250, .15, n), bp * _ln(rng, 70, .3, n)
        syn, ack, rst = np.ones(n), fp + bp, c([0, 1], n, p=[.95, .05])
        port = c([443, 22, 53, 21], n, p=[.55, .2, .15, .1])
    df = pd.DataFrame(dict(zip(RAW, [dur, fp, bp, fb, bb, syn, ack, rst, port])))
    for col in RAW[1:]:
        df[col] = np.round(df[col]).astype(int).clip(lower=0)
    df["fwd_packets"] = df["fwd_packets"].clip(lower=1)
    df["label"] = label
    return df


SERVERS = ["10.0.1.5", "10.0.1.8", "10.0.1.20"]
# episode size range, seconds between flows
EPISODES = {"port_scan": ((50, 250), 0.3), "brute_force": ((25, 150), 3.0), "dos": ((60, 300), 0.4),
            "botnet_beacon": ((20, 60), None), "data_exfiltration": ((3, 15), 45.0)}


def _episodes(rng, df, label, span):
    """Give each attack burst its own source, target and rhythm."""
    (low, high), gap = EPISODES[label]
    out, start_row = [], 0
    while start_row < len(df):
        e = df.iloc[start_row:start_row + int(rng.integers(low, high))].copy()
        start_row += len(e)
        if label in ("botnet_beacon", "data_exfiltration"):
            e["src_ip"] = f"10.0.0.{rng.integers(60, 250)}"  # compromised inside host
        else:
            net = rng.choice(["192.0.2", "198.51.100", "203.0.113"])
            e["src_ip"] = f"{net}.{rng.integers(1, 255)}"
        e["dst_ip"] = rng.choice(SERVERS)
        if label != "port_scan":
            e["dst_port"] = e["dst_port"].iloc[0]
        if gap is None:
            period = rng.uniform(15, 60)
            gaps = period * rng.normal(1, rng.uniform(0.02, 0.2), len(e)).clip(0.3)
        else:
            gaps = rng.exponential(gap, len(e))
        t = np.cumsum(gaps)
        e["t"] = rng.uniform(0, max(span - t[-1], 1)) + t
        out.append(e)
    return pd.concat(out)


def _benign(rng, df, span):
    """Normal traffic, including look-alikes: scheduled health checks and quick bursts."""
    df = df.copy()
    df["src_ip"] = [f"10.0.0.{i}" for i in rng.integers(10, 60, len(df))]
    df["dst_ip"] = rng.choice(SERVERS, len(df))
    df["t"] = rng.uniform(0, span, len(df))
    n_sched, n_burst = int(len(df) * 0.04), int(len(df) * 0.15)

    row = 0
    while row < n_sched:  # monitoring agents: small, clockwork, harmless
        size = min(int(rng.integers(20, 60)), n_sched - row)
        idx = df.index[row:row + size]
        period = rng.uniform(15, 60)
        t = np.cumsum(period * rng.normal(1, rng.uniform(0.02, 0.2), size).clip(0.3))
        small = _block(rng, "botnet_beacon", size)
        df.loc[idx, RAW] = small[RAW].to_numpy()
        df.loc[idx, "dst_port"] = rng.choice([443, 8080])
        df.loc[idx, "src_ip"] = f"10.0.0.{rng.integers(10, 60)}"
        df.loc[idx, "dst_ip"] = rng.choice(SERVERS)
        df.loc[idx, "t"] = rng.uniform(0, max(span - t[-1], 1)) + t
        df.loc[idx, "kind"] = "scheduled"
        row += size

    while row < n_sched + n_burst:  # page loads, syncs
        size = min(int(rng.integers(5, 40)), n_sched + n_burst - row)
        idx = df.index[row:row + size]
        df.loc[idx, "src_ip"] = f"10.0.0.{rng.integers(10, 60)}"
        df.loc[idx, "dst_ip"] = rng.choice(SERVERS)
        df.loc[idx, "dst_port"] = rng.choice([80, 443])
        df.loc[idx, "t"] = rng.uniform(0, span - 30) + rng.uniform(0, 30, size)
        row += size
    return df


def generate(n=20000, seed=42, noise=0.01):
    """Synthetic labelled capture. `noise` mislabels a share of rows so scores are not trivially perfect."""
    rng = np.random.default_rng(seed)
    span = float(max(3600, n))
    weights = [.70, .08, .07, .07, .05, .03]
    parts = []
    for label, weight in zip(CLASSES, weights):
        block = _block(rng, label, int(n * weight)).reset_index(drop=True)
        block["kind"] = label
        parts.append(_benign(rng, block, span) if label == "benign" else _episodes(rng, block, label, span))
    df = pd.concat(parts).sort_values("t").reset_index(drop=True)
    flip = rng.random(len(df)) < noise
    df.loc[flip, "label"] = rng.choice(CLASSES, flip.sum())
    start = pd.Timestamp("2026-01-01 09:00:00")
    df["timestamp"] = (start + pd.to_timedelta(df.pop("t"), unit="s")).astype(str)
    return df


# CIC-IDS2017 / CICFlowMeter column names -> CYBERHAWK schema
CIC_MAP = {
    "Flow Duration": "duration_s", "Total Fwd Packets": "fwd_packets",
    "Total Backward Packets": "bwd_packets", "Total Length of Fwd Packets": "fwd_bytes",
    "Total Length of Bwd Packets": "bwd_bytes", "SYN Flag Count": "syn_count",
    "ACK Flag Count": "ack_count", "RST Flag Count": "rst_count",
    "Destination Port": "dst_port", "Label": "label", "Source IP": "src_ip",
    "Destination IP": "dst_ip", "Timestamp": "timestamp",
}


def _cic_label(name):
    n = str(name).lower()
    for key, cls in [("benign", "benign"), ("portscan", "port_scan"), ("patator", "brute_force"),
                     ("brute", "brute_force"), ("dos", "dos"), ("bot", "botnet_beacon"),
                     ("infiltration", "data_exfiltration")]:
        if key in n:
            return cls
    return None  # classes we do not model (web attacks, Heartbleed) are dropped


def _clean_ip(v):
    try:
        return str(ipaddress.ip_address(str(v).strip()))
    except ValueError:
        return "unknown"


def _cic_time(column):
    """CIC-IDS2017 writes day/month/year and a 12-hour clock without AM/PM (capture ran 08:00-17:00)."""
    t = pd.to_datetime(column.astype(str).str.strip(), errors="coerce", format="mixed", dayfirst=True)
    return t + pd.to_timedelta(((t.dt.hour >= 1) & (t.dt.hour < 8)).astype(int) * 12, unit="h")


def normalise(df, require_label=False):
    """Accept the native schema or CIC-IDS2017 columns; validate and clean."""
    df = df.rename(columns=lambda c: str(c).strip())
    cic = "Flow Duration" in df.columns
    if cic:
        df = df.rename(columns=CIC_MAP)
    missing = [c for c in RAW if c not in df.columns]
    if missing:
        raise ValueError(f"CSV is missing columns: {', '.join(missing)}")
    # columns the app adds itself must never be taken from the file
    df = df.drop(columns=[c for c in OWN_COLUMNS if c in df.columns])
    for col in RAW:
        df[col] = pd.to_numeric(df[col], errors="coerce")
    df = df.replace([np.inf, -np.inf], np.nan).dropna(subset=RAW)
    if cic:
        df["duration_s"] = df["duration_s"] / 1e6  # CICFlowMeter uses microseconds
        if "label" in df:
            df["label"] = df["label"].map(_cic_label)
    df[RAW] = df[RAW].clip(lower=0, upper=1e12)  # larger values overflow the model's 32-bit floats
    if require_label:
        if "label" not in df:
            raise ValueError("Training CSV needs a label column")
        df = df[df["label"].isin(CLASSES)]
    for col in ("src_ip", "dst_ip"):
        df[col] = df[col].map(_clean_ip) if col in df else "unknown"
    ts = None
    if "timestamp" in df:
        ts = _cic_time(df["timestamp"]) if cic else pd.to_datetime(df["timestamp"], errors="coerce", format="mixed")
    df["timestamp"] = ts.astype(str) if ts is not None else ""
    if df.empty:
        raise ValueError("No valid rows found in CSV")
    return df.reset_index(drop=True)
