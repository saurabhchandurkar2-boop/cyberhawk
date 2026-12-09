"""Train and test on the CIC-IDS2017 'GeneratedLabelledFlows' CSV files."""
import json
from pathlib import Path

import pandas as pd

from . import data, model
from .windows import add_windows

REAL_DIR = model.MODEL_DIR / "real"


def load_file(path, cap):
    wanted = set(data.CIC_MAP)
    df = pd.read_csv(path, usecols=lambda c: c.strip() in wanted, encoding="cp1252",
                     encoding_errors="replace", low_memory=False)
    df = data.normalise(df, require_label=True)
    df = add_windows(df)  # on every flow, before sampling, so the counts are true
    # keep at most `cap` rows per class, in their original order
    keep = df.groupby("label", group_keys=False)["label"].apply(
        lambda g: g.sample(min(len(g), cap), random_state=42))
    return df.loc[keep.index.sort_values()]


def load_folder(folder, cap=15000):
    """Within each file and class: earlier 75% for training, later 25% for testing."""
    files = sorted(p for p in Path(folder).rglob("*") if p.suffix.lower() == ".csv")
    if not files:
        raise ValueError(f"No CSV files found in {folder}")
    train, test = [], []
    for path in files:
        print(f"Reading {path.name} ...", flush=True)
        try:
            part = load_file(path, cap)
        except ValueError as err:
            print(f"  skipped: {err}")
            continue
        print("  using", part["label"].value_counts().to_dict())
        a, b = model.split_by_time(part)
        train.append(a)
        test.append(b)
    if not train:
        raise ValueError("None of the files could be used")
    return pd.concat(train, ignore_index=True), pd.concat(test, ignore_index=True)


def train_real(folder, out=REAL_DIR, cap=15000):
    train, test = load_folder(folder, cap)
    if not (train.label != "benign").any():
        raise ValueError("The files contain no attack rows. Add more CIC-IDS2017 days.")
    has_ip = bool((train.src_ip != "unknown").any())
    if not has_ip:
        print("WARNING: no source IPs, so timing features do nothing. Use GeneratedLabelledFlows.")
    print("Training and testing. This can take a while ...", flush=True)
    metrics = model.train(train, out, source="CIC-IDS2017 lab benchmark", test_df=test)
    metrics["train_rows"], metrics["has_ip"] = int(len(train)), has_ip
    (Path(out) / "metrics.json").write_text(json.dumps(metrics, indent=2))
    return metrics
