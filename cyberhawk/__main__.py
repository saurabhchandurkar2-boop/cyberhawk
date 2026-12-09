"""CLI: python -m cyberhawk [serve|train|scan FILE]"""
import argparse

import pandas as pd

from . import analyst, data, model
from .pipeline import analyse


def main():
    p = argparse.ArgumentParser(prog="cyberhawk")
    sub = p.add_subparsers(dest="cmd")
    s = sub.add_parser("serve")
    s.add_argument("--port", type=int, default=8000)
    t = sub.add_parser("train")
    t.add_argument("--csv", help="labelled CSV (native or CIC-IDS2017 columns)")
    r = sub.add_parser("train-real", help="train on a folder of CIC-IDS2017 CSV files")
    r.add_argument("folder", nargs="?", default="data")
    c = sub.add_parser("scan")
    c.add_argument("file")
    a = p.parse_args()

    if a.cmd == "train":
        if a.csv:
            df = data.normalise(pd.read_csv(a.csv, encoding_errors="replace"), require_label=True)
            m = model.train(df, source=a.csv)
        else:
            m = model.train_synthetic()
        print(f"Macro F1: {m['macro_f1']}  False-positive rate: {m['false_positive_rate']}")
        print("Unseen-attack detection:", m["unseen_attack_detection"])
        old = m["baseline"]
        print(f"Without timing features -> Macro F1: {old['macro_f1']}  False-positive rate: {old['false_positive_rate']}")
        print("Unseen-attack detection:", old["unseen_attack_detection"])
    elif a.cmd == "train-real":
        from .realdata import REAL_DIR, train_real
        try:
            m = train_real(a.folder)
        except ValueError as err:
            raise SystemExit(f"Cannot train: {err}")
        print(f"\nReal-data test -> Macro F1: {m['macro_f1']}  False-positive rate: {m['false_positive_rate']}")
        for name, row in m["per_class"].items():
            print(f"  {name:18s} recall {row['recall']}  precision {row['precision']}  test rows {int(row['support'])}")
        print(f"Saved to {REAL_DIR}. Start the app and open the Model page.")
    elif a.cmd == "scan":
        result = analyse(model.Detector.load(), data.normalise(pd.read_csv(a.file)))
        print(result["summary"])
        for inc in result["incidents"][:5]:
            print("\n" + analyst.report(inc))
    else:
        from .app import create_app
        port = getattr(a, "port", 8000)
        app = create_app(warm=True)
        print(f"CYBERHAWK running at http://127.0.0.1:{port}")
        app.run(host="127.0.0.1", port=port)


if __name__ == "__main__":
    main()
