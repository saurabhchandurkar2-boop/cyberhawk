"""Why were the later botnet flows missed? Reads the data folder, changes nothing."""
import sys

import pandas as pd

from cyberhawk import model, realdata
from cyberhawk.data import RAW
from cyberhawk.windows import WINDOW


def main(folder="data"):
    # the botnet rows all come from the files that contain them; read only those
    files = [p for p in sorted(realdata.Path(folder).rglob("*.csv")) if "Friday-WorkingHours-Morning" in p.name]
    files = files or sorted(realdata.Path(folder).rglob("*.csv"))
    parts = [realdata.load_file(p, 15000) for p in files]
    train, test = zip(*(model.split_by_time(p) for p in parts))
    train, test = pd.concat(train), pd.concat(test)
    groups = {"bot_train": train[train.label == "botnet_beacon"], "bot_test": test[test.label == "botnet_beacon"],
              "normal_test": test[test.label == "benign"]}
    print("\nTypical (median) values")
    print(pd.DataFrame({k: g[RAW + WINDOW].median() for k, g in groups.items()}).round(2).to_string())
    print("\nTop destination ports")
    for name, g in groups.items():
        print(f"  {name:12s}", g.dst_port.astype(int).value_counts().head(4).to_dict())
    print("\nTime range")
    for name, g in groups.items():
        print(f"  {name:12s} {g.timestamp.min()}  to  {g.timestamp.max()}  ({len(g)} rows)")

    # Diagnostic only: random mixing leaks the answer, so never quote this score
    both = pd.concat([train, test]).sample(frac=1, random_state=1)
    cut = int(len(both) * 0.75)
    mixed = model.Detector().fit(both.iloc[:cut])
    held = both.iloc[cut:]
    bots = held[held.label == "botnet_beacon"]
    print(f"\nBotnet caught if rows are mixed randomly (diagnostic only): "
          f"{(mixed.predict(bots).label == 'botnet_beacon').mean():.1%} of {len(bots)}")


if __name__ == "__main__":
    main(*sys.argv[1:])
