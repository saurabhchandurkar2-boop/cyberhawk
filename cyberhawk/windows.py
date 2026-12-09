"""Behaviour over time. Each flow only sees its own past (5 minute trailing window)."""
from collections import Counter, deque

import numpy as np
import pandas as pd

WINDOW_S = 300
WINDOW = ["src_flows_5m", "service_flows_5m", "src_ports_5m", "timing_variation"]
UNKNOWN = {"src_flows_5m": 1, "service_flows_5m": 1, "src_ports_5m": 1, "timing_variation": 1.0}


def add_windows(df):
    """Rows without a source IP or timestamp get neutral values."""
    df = df.reset_index(drop=True).copy()
    values = {c: np.full(len(df), UNKNOWN[c], dtype=float) for c in WINDOW}
    if {"src_ip", "dst_ip", "timestamp"} <= set(df.columns):
        when = pd.to_datetime(df["timestamp"], errors="coerce", format="mixed", utc=True)
        ok = (when.notna() & (df["src_ip"] != "unknown")).to_numpy()
        seconds = ((when - pd.Timestamp(0, tz="UTC")) / pd.Timedelta(seconds=1)).to_numpy()
        src, dst, port = df["src_ip"].to_numpy(), df["dst_ip"].to_numpy(), df["dst_port"].to_numpy()
        recent, ports, services = {}, {}, {}
        for i in sorted(np.flatnonzero(ok), key=lambda k: seconds[k]):
            t, s = seconds[i], src[i]
            q = recent.setdefault(s, deque())
            seen = ports.setdefault(s, Counter())
            q.append((t, port[i]))
            seen[port[i]] += 1
            while t - q[0][0] > WINDOW_S:
                _, old = q.popleft()
                seen[old] -= 1
                if not seen[old]:
                    del seen[old]
            times = services.setdefault((s, dst[i], port[i]), deque())
            times.append(t)
            while t - times[0] > WINDOW_S:
                times.popleft()
            values["src_flows_5m"][i] = len(q)
            values["service_flows_5m"][i] = len(times)
            values["src_ports_5m"][i] = len(seen)
            if len(times) >= 4:  # low variation = clockwork, typical of automation
                gaps = np.diff(list(times)[-11:])
                values["timing_variation"][i] = min(gaps.std() / max(gaps.mean(), 1e-9), 5.0)
    for col in WINDOW:
        df[col] = values[col]
    return df
