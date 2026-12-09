"""Download CIC-IDS2017 labelled flows from a public Hugging Face copy and save them as CSV.

Source (third-party mirror, not the official CIC server):
https://huggingface.co/datasets/bvsam/cic-ids-2017  (folder traffic_labels)
"""
import json
import shutil
import urllib.request
from pathlib import Path
from urllib.parse import quote

import pandas as pd

REPO = "datasets/bvsam/cic-ids-2017"
LIST_URL = f"https://huggingface.co/api/{REPO}/tree/main/traffic_labels"
FILE_URL = f"https://huggingface.co/{REPO}/resolve/main/"
DATA = Path(__file__).resolve().parent / "data"
NEEDED = ["Source IP", "Destination IP", "Destination Port", "Timestamp", "Flow Duration",
          "Total Fwd Packets", "Total Backward Packets", "Total Length of Fwd Packets",
          "Total Length of Bwd Packets", "SYN Flag Count", "ACK Flag Count", "RST Flag Count", "Label"]


def fetch(url):
    return urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "cyberhawk"}), timeout=120)


def convert(parquet, csv):
    df = pd.read_parquet(parquet)
    df = df.rename(columns=lambda c: str(c).strip())
    missing = [c for c in NEEDED if c not in df.columns]
    if missing:
        raise SystemExit(f"This copy lacks columns {missing}.\nIt has: {list(df.columns)}\nSend this message to Claude.")
    df = df[NEEDED].copy()
    if pd.api.types.is_datetime64_any_dtype(df["Timestamp"]):
        df["Timestamp"] = df["Timestamp"].dt.strftime("%d/%m/%Y %H:%M:%S")  # format the loader expects
    df.to_csv(csv, index=False)
    return len(df)


def main():
    work = DATA / "_download"
    work.mkdir(parents=True, exist_ok=True)
    with fetch(LIST_URL) as r:
        files = [f["path"] for f in json.load(r) if f["path"].endswith(".parquet")]
    if not files:
        raise SystemExit("No data files found at the source.")
    for n, path in enumerate(files, 1):
        name = Path(path).name
        csv = DATA / (Path(name).stem + ".csv")
        if csv.exists():
            print(f"[{n}/{len(files)}] already have {csv.name}")
            continue
        print(f"[{n}/{len(files)}] downloading {name} ...", flush=True)
        local = work / name
        with fetch(FILE_URL + quote(path)) as r, open(local, "wb") as out:
            shutil.copyfileobj(r, out)
        partial = csv.with_suffix(".part")  # a half-written file is never mistaken for a finished one
        rows = convert(local, partial)
        partial.replace(csv)
        local.unlink()
        print(f"    saved {rows:,} rows")
    print("Done.")


if __name__ == "__main__":
    main()
