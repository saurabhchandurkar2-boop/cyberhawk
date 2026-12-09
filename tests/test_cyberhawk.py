import io
import json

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


# ---- v5 analyst (Ollama is replaced by a fake: no real model runs in tests)
from cyberhawk import analyst


def fake_ollama(monkeypatch, answer="Start with #1.", up=True, installed=True):
    def call(path, body=None, timeout=120):
        if not up:
            raise OSError("down")
        if path == "/api/tags":
            return {"models": [{"name": analyst.model_name()}] if installed else []}
        return {"message": {"content": answer}}
    monkeypatch.setattr(analyst, "_call", call)


def test_analyst_status_cases(monkeypatch):
    fake_ollama(monkeypatch, up=False)
    assert not analyst.status()["ready"] and "not running" in analyst.status()["message"]
    fake_ollama(monkeypatch, installed=False)
    assert "ollama pull" in analyst.status()["message"]
    fake_ollama(monkeypatch)
    assert analyst.status()["ready"]


def test_llm_answer_used_and_checked(client, monkeypatch):
    scan = client.post("/api/demo", headers=H).get_json()
    fake_ollama(monkeypatch, "Start with #1.")
    assert analyst.ask("what first?", scan)["engine"].startswith("Ollama")
    for bad in ("Look at #99999.", "   "):
        fake_ollama(monkeypatch, bad)
        r = analyst.ask("what first?", scan)
        assert r["engine"].startswith("offline (answer not used") and "MITRE" in r["answer"]


def test_offline_when_ollama_down(client, monkeypatch):
    scan = client.post("/api/demo", headers=H).get_json()
    fake_ollama(monkeypatch, up=False)
    assert analyst.ask("what first?", scan)["engine"] == "offline (Ollama is not reachable)"
    assert "flagged" in analyst.summarize(scan)["answer"]


def test_evidence_packet_has_no_free_text(client):
    scan = client.post("/api/demo", headers=H).get_json()
    packet = json.loads(analyst._evidence(scan))
    assert len(packet["incidents"]) <= 10 and "timestamp" not in json.dumps(packet)


def test_analyst_endpoints(client, monkeypatch):
    fake_ollama(monkeypatch, up=False)
    assert client.get("/api/analyst").get_json()["ready"] is False
    scan = client.post("/api/demo", headers=H).get_json()
    assert client.post(f"/api/scans/{scan['id']}/summary", headers=H).status_code == 200
    assert client.post("/api/scans/9999/summary", headers=H).status_code == 404


def test_wrong_pairing_unknown_address_and_timeout_are_caught(client, monkeypatch):
    scan = client.post("/api/demo", headers=H).get_json()
    inc = scan["incidents"]
    a, b = next((x, y) for x in inc for y in inc
                if x["source"] != y["source"] and x["source"] not in [y["source"], *y["targets"]])
    good = f"#{a['id']} comes from {a['source']}."
    wrong = f"- {a['source']} (source of incident #{a['id']} and #{b['id']})"
    for text, ok in [(good, True), (wrong, False), ("Look at 10.99.99.99.", False)]:
        fake_ollama(monkeypatch, text)
        assert analyst.ask("which machine?", scan)["engine"].startswith("Ollama") == ok

    def slow(path, body=None, timeout=0):
        raise TimeoutError("timed out")
    monkeypatch.setattr(analyst, "_call", slow)
    assert analyst.summarize(scan)["engine"] == "offline (the model took too long)"


def test_incident_lookup_and_totals(client, monkeypatch):
    scan = client.post("/api/demo", headers=H).get_json()
    fake_ollama(monkeypatch, "should not be used")
    r = analyst.ask("incident #1", scan)
    assert r["engine"].startswith("built-in") and "MITRE" in r["answer"]
    first = json.loads(analyst._evidence(scan))["incidents"][0]
    assert first["total_mb_sent_in_incident"] == round(scan["incidents"][0]["bytes_sent"] / 1e6, 2)


def test_invented_numbers_and_missing_facts_are_rejected(client, monkeypatch):
    scan = client.post("/api/demo", headers=H).get_json()
    sheet, line = analyst.facts(scan)
    first = scan["incidents"][0]
    ok = f"Start with #{first['id']} from {first['source']}, {first['flows']} flows."
    for text, expect in [(ok, True), (ok + " Also 7777 hosts.", False)]:
        fake_ollama(monkeypatch, text)
        assert analyst.ask("what should I fix first?", scan)["engine"].startswith("Ollama") == expect
    fake_ollama(monkeypatch, "Start with #1 first.")  # priority answer must name the computed first incident
    assert analyst.ask("what should I fix first?", scan)["answer"].endswith(line)
    fake_ollama(monkeypatch, "There are two incidents of concern.")
    r = analyst.summarize(scan)
    assert r["engine"].startswith("offline") and "left out" in r["engine"]
    fake_ollama(monkeypatch, f"There are {sheet['open_incidents']} open incidents. Start with #{first['id']}.")
    r = analyst.summarize(scan)
    assert r["engine"].startswith("Ollama") and "Checked facts" in r["answer"]


def test_rounded_numbers_are_accepted(client, monkeypatch):
    scan = client.post("/api/demo", headers=H).get_json()
    mb = analyst.facts(scan)[0]["largest_outbound"][0]["total_mb_sent"]
    analyst.check_numbers(f"About {round(mb, 1)} MB left the network.", scan)
    with pytest.raises(ValueError):
        analyst.check_numbers(f"About {mb + 50} MB left the network.", scan)


def test_facts_follow_status(client):
    scan = client.post("/api/demo", headers=H).get_json()
    before = analyst.facts(scan)[0]["open_incidents"]
    scan["incidents"][0]["status"] = "Resolved"
    assert analyst.facts(scan)[0]["open_incidents"] == before - 1


def test_invented_actions_rejected_and_plain_incident_wording_accepted(client, monkeypatch):
    scan = client.post("/api/demo", headers=H).get_json()
    n = analyst.facts(scan)[0]["open_incidents"]
    fake_ollama(monkeypatch, f"There are {n} open incidents. The botnet incidents are being monitored.")
    r = analyst.summarize(scan)
    assert r["engine"].startswith("offline") and "being monitored" in r["engine"]
    fake_ollama(monkeypatch, "Look at incident 1 first.")
    assert analyst.ask("what should I fix first?", scan)["engine"].startswith("Ollama")
    fake_ollama(monkeypatch, "Look at incident 100 first.")  # \b stops "#1" matching inside another number
    assert not analyst.ask("what should I fix first?", scan)["engine"].startswith("Ollama")


# ---- hardening regressions ----
GOOD = "duration_s,fwd_packets,bwd_packets,fwd_bytes,bwd_bytes,syn_count,ack_count,rst_count,dst_port\n"
ROW = "1,2,2,100,100,1,1,0,80\n"


def post(client, raw, name="x.csv"):
    return client.post("/api/upload", data={"file": (io.BytesIO(raw), name)}, headers=H,
                       content_type="multipart/form-data")


@pytest.mark.parametrize("raw", [b"", b"   \n", (GOOD).encode(), bytes(range(256)) * 20,
                                 b"<html><body>hi</body></html>"])
def test_bad_files_give_json_400(client, raw):
    r = post(client, raw)
    assert r.status_code == 400 and "error" in r.get_json()


@pytest.mark.parametrize("sep", [",", ";", "\t", "|"])
def test_other_delimiters_and_bom(client, sep):
    text = ("﻿" + GOOD + ROW * 3).replace(",", sep).encode("utf-8")
    assert post(client, text).status_code == 200


def test_huge_numbers_and_clashing_columns(client):
    head = GOOD.strip() + ",predicted,risk,confidence,src_flows_5m,anomaly_score\n"
    raw = (head + "1e300,2,2,1e300,100,1,1,0,80,x,y,z,9,q\n" * 3).encode()
    r = post(client, raw)
    assert r.status_code == 200, r.get_json()


def test_json_errors_for_404_and_413(folder, tmp_path):
    app = create_app(folder, tmp_path / "e.db")
    c = app.test_client()
    r = c.get("/api/nothing")
    assert r.status_code == 404 and r.get_json()["error"]
    app.config["MAX_CONTENT_LENGTH"] = 50
    r = post(c, (GOOD + ROW * 20).encode())
    assert r.status_code == 413 and "too large" in r.get_json()["error"]


def test_many_sources_is_fast_and_capped(folder, monkeypatch):
    import time
    from cyberhawk import pipeline
    monkeypatch.setattr(pipeline, "MAX_INCIDENTS", 40)
    monkeypatch.setattr(pipeline, "MAX_EXPLAINED", 10)
    df = data.generate(3000, seed=3, noise=0)
    df["src_ip"] = [f"10.{i // 250}.{i % 250}.1" for i in range(len(df))]
    t = time.time()
    res = analyse(model.Detector.load(folder), data.normalise(df))
    assert time.time() - t < 20
    s, inc = res["summary"], res["incidents"]
    assert s["incidents"] > 40 and s["incidents_kept"] == 40 and len(inc) == 40
    assert sum(i["explained"] for i in inc) <= 10 and inc[0]["explained"]
    assert all("_worst" not in i for i in inc)
    assert sum(a["as_source"] for a in res["assets"]) > 0 and res["timeline"]


def test_store_migrates_old_db_and_prunes(tmp_path, monkeypatch):
    import sqlite3
    from cyberhawk.store import Store
    p = tmp_path / "old.db"
    db = sqlite3.connect(p)
    db.execute("CREATE TABLE scans (id INTEGER PRIMARY KEY, name TEXT, created TEXT DEFAULT CURRENT_TIMESTAMP, result TEXT)")
    db.execute("INSERT INTO scans (name, result) VALUES ('old', ?)", (json.dumps({"summary": {"flows": 1}, "incidents": []}),))
    db.commit(); db.close()
    s = Store(p)
    assert s.history()[0]["flows"] == 1
    monkeypatch.setattr(Store, "KEEP", 3)
    for n in range(6):
        s.add(f"n{n}", {"summary": {"flows": n}, "incidents": []})
    assert len(s.history()) == 3 and s.history()[0]["flows"] == 5


def test_damaged_model_is_replaced_not_fatal(tmp_path, capsys):
    import shutil
    from cyberhawk import model as m
    d = tmp_path / "m"
    m.train_synthetic(d, rows=3000)
    for bad in (b"not a model", b""):
        (d / m.MODEL_FILE).write_bytes(bad)
        app = create_app(d, tmp_path / "d.db")
        assert app.test_client().get("/api/health").status_code == 200
        assert (d / (m.MODEL_FILE + ".damaged")).exists()


def test_damaged_or_missing_metrics_rebuild(tmp_path):
    from cyberhawk import model as m
    d = tmp_path / "m"
    m.train_synthetic(d, rows=3000)
    (d / "metrics.json").write_text("{broken")
    c = create_app(d, tmp_path / "d.db").test_client()
    assert c.get("/api/metrics").status_code == 200


def test_wrong_object_in_model_file_is_rejected(tmp_path):
    import joblib
    from cyberhawk import model as m
    joblib.dump({"a": 1}, tmp_path / m.MODEL_FILE)
    with pytest.raises(ValueError):
        m.Detector.load(tmp_path)


def test_save_leaves_no_temp_file(tmp_path):
    from cyberhawk import model as m
    m.train_synthetic(tmp_path, rows=3000)
    assert not list(tmp_path.glob("*.tmp"))


# ---- v6 PDF report ----
def test_pdf_report_downloads_and_is_a_pdf(client):
    scan = client.post("/api/demo", headers=H).get_json()
    r = client.get(f"/api/scans/{scan['id']}/report.pdf")
    assert r.status_code == 200 and r.mimetype == "application/pdf"
    assert r.data.startswith(b"%PDF") and len(r.data) > 5000
    assert client.get("/api/scans/9999/report.pdf").status_code == 404


def test_pdf_handles_empty_scan_and_hostile_text(folder):
    from cyberhawk import report
    quiet = analyse(model.Detector.load(folder), data.normalise(data.generate(300, seed=5, noise=0).query("label == 'benign'")))
    quiet.update(id=1, name="<b>x</b>&<script>", created="now")
    assert report.build_pdf(quiet).startswith(b"%PDF")
    busy = analyse(model.Detector.load(folder), data.normalise(data.generate(1500, seed=7, noise=0)))
    busy.update(id=2, name="a & b <i>", created="now")
    assert report.build_pdf(busy).startswith(b"%PDF")
