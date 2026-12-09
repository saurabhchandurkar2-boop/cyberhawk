import io

import pandas as pd
import pytest

from cyberhawk import data, model
from cyberhawk.app import create_app
from cyberhawk.pipeline import analyse
from cyberhawk.realdata import train_real
from cyberhawk.windows import WINDOW, add_windows

H = {"X-CyberHawk": "1"}


@pytest.fixture(scope="module")
def folder(tmp_path_factory):
    d = tmp_path_factory.mktemp("m")
    model.train_synthetic(d, rows=8000)
    return d


@pytest.fixture()
def client(folder, tmp_path):
    return create_app(folder, tmp_path / "t.db").test_client()


def test_detects_known_attacks(folder):
    result = analyse(model.Detector.load(folder), data.normalise(data.generate(2000, seed=7, noise=0)))
    found = {i["type"] for i in result["incidents"]}
    assert set(data.CLASSES[1:]) <= found


def test_cic_columns_are_converted():
    row = {" " + k: 1 for k in data.CIC_MAP}
    row.update({" Flow Duration": 2_000_000, " Label": "PortScan"})
    df = data.normalise(pd.DataFrame([row]), require_label=True)
    assert df.duration_s[0] == 2 and df.label[0] == "port_scan"


def test_bad_input_rejected():
    with pytest.raises(ValueError):
        data.normalise(pd.DataFrame({"a": [1]}))


def test_hostile_ip_text_is_removed():
    df = data.generate(100)
    df["src_ip"] = "<script>alert(1)</script>"
    assert set(data.normalise(df).src_ip) == {"unknown"}


def test_api_flow(client):
    scan = client.post("/api/demo", headers=H).get_json()
    assert scan["summary"]["incidents"] > 0
    r = client.post(f"/api/scans/{scan['id']}/ask", headers=H, json={"question": "what first?"})
    assert "MITRE" in r.get_json()["answer"]
    csv = data.generate(300).drop(columns="label").to_csv(index=False).encode()
    r = client.post("/api/upload", headers=H, data={"file": (io.BytesIO(csv), "x.csv")})
    assert r.status_code == 200
    assert client.get("/api/metrics").status_code == 200


def test_api_protection(client):
    assert client.post("/api/demo").status_code == 403
    assert client.get("/api/health", headers={"Host": "evil.example"}).status_code == 400
    r = client.post("/api/upload", headers=H, data={"file": (io.BytesIO(b"a,b\n1,2"), "x.csv")})
    assert r.status_code == 400


def test_windows_only_look_backwards():
    df = data.generate(1000, seed=3)
    full = add_windows(df)
    half = add_windows(df.iloc[:500])
    pd.testing.assert_frame_equal(full.iloc[:500][WINDOW], half[WINDOW])


def test_clockwork_traffic_has_low_variation():
    df = pd.DataFrame({"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 443,
                       "timestamp": [f"2026-01-01 00:00:{s:02d}" for s in range(0, 50, 5)]})
    out = add_windows(df)
    assert out.timing_variation.iloc[-1] < 0.01 and out.src_flows_5m.iloc[-1] == 10


def test_missing_time_is_neutral(folder):
    df = data.generate(300).drop(columns=["timestamp", "src_ip"])
    assert analyse(model.Detector.load(folder), data.normalise(df))["summary"]["flows"] == 300


def test_overview_and_status(client):
    scan = client.post("/api/demo", headers=H).get_json()
    assert sum(map(sum, scan["timeline"]["series"].values())) == scan["summary"]["alerts"]
    assert scan["assets"] and len(scan["tactics"]) == 5
    url = f"/api/scans/{scan['id']}/incidents/1/status"
    assert client.post(url, headers=H, json={"status": "Resolved"}).status_code == 200
    assert client.get(f"/api/scans/{scan['id']}").get_json()["incidents"][0]["status"] == "Resolved"
    assert client.post(url, headers=H, json={"status": "x"}).status_code == 400


def test_cic_clock_is_day_first_and_afternoon():
    row = {k: 1 for k in data.CIC_MAP}
    row.update({"Timestamp": "7/7/2017 3:30", "Label": "BENIGN"})
    other = dict(row, Timestamp="03/07/2017 08:55:58")
    out = data.normalise(pd.DataFrame([row, other]))
    assert list(out.timestamp) == ["2017-07-07 15:30:00", "2017-07-03 08:55:58"]


def test_train_on_cic_folder(tmp_path):
    names = {"benign": "BENIGN", "port_scan": "PortScan", "brute_force": "SSH-Patator", "dos": "DDoS",
             "botnet_beacon": "Bot", "data_exfiltration": "Infiltration"}
    df = data.generate(4000, seed=5)
    df["duration_s"] *= 1e6
    df["label"] = df["label"].map(names)
    df["timestamp"] = pd.to_datetime(df.timestamp, format="mixed").dt.strftime("%d/%m/%Y %H:%M")
    df = df.rename(columns={v: " " + k for k, v in data.CIC_MAP.items()}).drop(columns="kind")
    df.to_csv(tmp_path / "Friday.csv", index=False)
    m = train_real(tmp_path, tmp_path / "out")
    assert m["has_ip"] and set(m["per_class"]) == set(data.CLASSES)
