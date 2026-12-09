"""Hybrid detector: supervised classifier + benign-only anomaly detector."""
import json
import tempfile
from pathlib import Path

import os

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix

from . import data
from .data import CLASSES, RAW
from .windows import WINDOW, add_windows

MODEL_FILE = "detector_v2.joblib"  # new name so a v1 model is never loaded by mistake



def _model_dir(preferred=Path(__file__).resolve().parent.parent / "models"):
    """Use the project folder if it is writable, otherwise the user's home folder."""
    try:
        preferred.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryFile(dir=preferred):
            pass
        return preferred
    except OSError:
        fallback = Path.home() / ".cyberhawk"
        print(f"Cannot write to {preferred}. Saving model and history in {fallback}")
        return fallback


MODEL_DIR = _model_dir()
LABELS = {
    "duration_s": "Flow duration (s)", "fwd_packets": "Packets sent", "bwd_packets": "Packets received",
    "fwd_bytes": "Bytes sent", "bwd_bytes": "Bytes received", "syn_count": "SYN flags",
    "ack_count": "ACK flags", "rst_count": "RST flags", "dst_port": "Destination port",
    "src_flows_5m": "Connections from source (5 min)", "service_flows_5m": "Repeats to same service (5 min)",
    "src_ports_5m": "Ports tried (5 min)", "timing_variation": "Timing variation (0 = clockwork)",
}


def features(df, windows=True):
    x = df[RAW + (WINDOW if windows else [])].astype(float).copy()
    dur = x["duration_s"].clip(lower=1e-3)
    pkts = x["fwd_packets"] + x["bwd_packets"]
    total = x["fwd_bytes"] + x["bwd_bytes"]
    x["bytes_per_s"] = total / dur
    x["packets_per_s"] = pkts / dur
    x["sent_share"] = x["fwd_bytes"] / total.clip(lower=1)
    x["avg_packet"] = total / pkts.clip(lower=1)
    x["syn_share"] = x["syn_count"] / pkts.clip(lower=1)
    return x


class Detector:
    def __init__(self, windows=True):
        self.windows = windows
        self.inputs = RAW + (WINDOW if windows else [])

    def prepare(self, df):
        """Add time-window columns once, using the whole capture."""
        if self.windows and not set(WINDOW) <= set(df.columns):
            return add_windows(df)
        return df

    def _x(self, df):
        return features(self.prepare(df), self.windows)

    def fit(self, df, seed=42):
        df = self.prepare(df)
        x = features(df, self.windows)
        y = df["label"].to_numpy()
        self.clf = RandomForestClassifier(n_estimators=120, min_samples_leaf=3, random_state=seed,
                                          class_weight="balanced_subsample", n_jobs=-1)
        self.clf.fit(x, y)
        benign = x[y == "benign"]
        if len(benign) < 100:
            raise ValueError("Need at least 100 benign flows to learn normal behaviour")
        self.iso = IsolationForest(n_estimators=200, random_state=seed).fit(np.log1p(benign))
        # threshold: only 1% of normal traffic should look anomalous
        self.threshold = float(np.quantile(-self.iso.score_samples(np.log1p(benign)), 0.99))
        self.baseline = benign[self.inputs].median().to_dict()
        return self

    def predict(self, df):
        x = self._x(df)
        proba = self.clf.predict_proba(x)
        classes = self.clf.classes_
        best = proba.argmax(axis=1)
        score = -self.iso.score_samples(np.log1p(x))
        out = pd.DataFrame({
            "label": classes[best], "confidence": proba[np.arange(len(x)), best],
            "anomaly_score": score, "is_anomaly": score > self.threshold,
        })
        # unfamiliar traffic that the classifier calls benign
        out.loc[(out.label == "benign") & out.is_anomaly, "label"] = "unknown_anomaly"
        p_benign = proba[:, list(classes).index("benign")]
        out["risk"] = np.where(out.label == "benign", (1 - p_benign) * 40,
                      np.where(out.label == "unknown_anomaly", 55,
                               50 + 40 * out.confidence + 10 * out.is_anomaly)).round().astype(int)
        return out

    def explain(self, df, labels, top=4):
        """Occlusion explanation: reset one field to its normal value and measure the probability drop."""
        classes = list(self.clf.classes_)
        rows = self.prepare(df)[self.inputs].reset_index(drop=True)
        n = len(rows)
        variants = [rows]
        for col in self.inputs:
            v = rows.copy()
            v[col] = self.baseline[col]
            variants.append(v)
        proba = self.clf.predict_proba(features(pd.concat(variants, ignore_index=True), self.windows))
        result = []
        for i, label in enumerate(labels):
            k = classes.index(label) if label in classes else classes.index("benign")
            items = []
            for j, col in enumerate(self.inputs, start=1):
                value, normal = float(rows.at[i, col]), float(self.baseline[col])
                if label == "unknown_anomaly":
                    impact = abs(np.log1p(value) - np.log1p(normal))
                else:
                    impact = float(proba[i, k] - proba[j * n + i, k])
                items.append({"feature": LABELS[col], "value": round(value, 3),
                              "normal": round(normal, 3), "impact": round(float(impact), 3)})
            items.sort(key=lambda d: d["impact"], reverse=True)
            result.append([d for d in items[:top] if d["impact"] > 0])
        return result

    def save(self, folder=MODEL_DIR):
        Path(folder).mkdir(parents=True, exist_ok=True)
        tmp = Path(folder) / (MODEL_FILE + ".tmp")
        joblib.dump(self, tmp)
        os.replace(tmp, Path(folder) / MODEL_FILE)  # never leaves a half-written model behind

    @staticmethod
    def load(folder=MODEL_DIR):
        # joblib files can run code: only load models you trained yourself
        found = joblib.load(Path(folder) / MODEL_FILE)
        if not isinstance(found, Detector):
            raise ValueError("The model file is not a CYBERHAWK detector")
        return found


def split_by_time(df, share=0.75):
    """Train on the earlier part of each class, test on the later part (no random mixing)."""
    order = pd.to_datetime(df["timestamp"], errors="coerce", format="mixed") if "timestamp" in df else None
    if order is not None:
        df = df.assign(_t=order).sort_values("_t", kind="stable").drop(columns="_t")
    position = df.groupby("label").cumcount() / df.groupby("label")["label"].transform("size")
    return df[position < share], df[position >= share]


def evaluate(train_df, test_df, windows=True, seed=42):
    """Scores on unseen traffic plus a 'never trained on this attack' experiment per class."""
    det = Detector(windows).fit(train_df, seed)
    test_df = det.prepare(test_df)
    train_df = det.prepare(train_df)
    pred = det.predict(test_df)
    y = test_df["label"].to_numpy()
    labels = [c for c in CLASSES if c in set(y)]
    report = classification_report(y, pred.label, labels=labels, output_dict=True, zero_division=0)
    benign = y == "benign"
    metrics = {
        "test_rows": int(len(test_df)),
        "macro_f1": round(report["macro avg"]["f1-score"], 4),
        "false_positive_rate": round(float((pred.label[benign] != "benign").mean()), 4),
        "per_class": {c: {k: round(report[c][k], 3) for k in ("precision", "recall", "f1-score", "support")}
                      for c in labels},
        "confusion": {"labels": labels, "matrix": confusion_matrix(y, pred.label, labels=labels).tolist()},
        "unseen_attack_detection": {},
    }
    if "kind" in test_df:
        scheduled = (test_df["kind"] == "scheduled").to_numpy() & benign
        if scheduled.any():
            metrics["scheduled_false_alarm_rate"] = round(float((pred.label[scheduled] != "benign").mean()), 4)
    for attack in labels:
        if attack == "benign":
            continue
        blind = Detector(windows).fit(train_df[train_df.label != attack], seed)
        p = blind.predict(test_df[test_df.label == attack])
        metrics["unseen_attack_detection"][attack] = round(float((p.label != "benign").mean()), 3)
    return metrics


def write_json(path, obj):
    tmp = Path(str(path) + ".tmp")
    tmp.write_text(json.dumps(obj, indent=2))
    os.replace(tmp, path)


def train(df, folder=MODEL_DIR, source="synthetic", test_df=None):
    """Evaluate with and without timing features, then fit the final model on all of `df`."""
    if test_df is None:
        df = df if set(WINDOW) <= set(df.columns) else add_windows(df)
        train_part, test_df = split_by_time(df)
    else:
        train_part = df
    metrics = evaluate(train_part, test_df, windows=True)
    metrics["baseline"] = evaluate(train_part, test_df, windows=False)
    metrics["data_source"] = source
    Detector().fit(df).save(folder)
    write_json(Path(folder) / "metrics.json", metrics)
    return metrics


def train_synthetic(folder=MODEL_DIR, rows=20000):
    """Train and test on two separate captures with different hosts and timings."""
    return train(data.generate(rows, seed=42), folder, test_df=data.generate(rows // 2, seed=1042))
