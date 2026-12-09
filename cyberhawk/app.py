"""Web API + dashboard. Local use by default."""
import json
from pathlib import Path

import pandas as pd
from flask import Flask, abort, jsonify, request

from . import analyst, data, model
from .pipeline import analyse
from .store import Store

MAX_ROWS = 100_000
STATUSES = ("New", "In progress", "Resolved", "False alarm")


def create_app(model_dir=model.MODEL_DIR, db_path=None):
    app = Flask(__name__, static_folder="static")
    app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024
    app.config["TRUSTED_HOSTS"] = ["127.0.0.1", "localhost"]  # blocks DNS rebinding
    model_dir = Path(model_dir)
    if not (model_dir / model.MODEL_FILE).exists():
        print("No model found. Training one on synthetic data...")
        model.train_synthetic(model_dir)
    detector = model.Detector.load(model_dir)
    store = Store(db_path or model_dir / "cyberhawk.db")

    @app.before_request
    def same_app_only():
        # a custom header cannot be added by another website without a CORS preflight
        if request.method == "POST" and request.headers.get("X-CyberHawk") != "1":
            abort(403, "Missing X-CyberHawk header")

    @app.errorhandler(ValueError)
    def bad_input(err):
        return jsonify(error=str(err)), 400

    def save(name, df):
        result = analyse(detector, data.normalise(df))
        return jsonify(store.get(store.add(name, result)))

    def scan_or_404(scan_id):
        scan = store.get(scan_id)
        if not scan:
            abort(404)
        return scan

    @app.get("/")
    def index():
        return app.send_static_file("index.html")

    @app.get("/api/health")
    def health():
        return jsonify(status="ok")

    @app.get("/api/metrics")
    def metrics():
        result = json.loads((model_dir / "metrics.json").read_text())
        real = model_dir / "real" / "metrics.json"
        if real.exists():
            result["real"] = json.loads(real.read_text())
        return jsonify(result)

    @app.get("/api/scans")
    def scans():
        return jsonify(store.history())

    @app.get("/api/scans/<int:scan_id>")
    def scan(scan_id):
        return jsonify(scan_or_404(scan_id))

    @app.post("/api/demo")
    def demo():
        seed = int(pd.Timestamp.now().timestamp()) % 100_000
        return save("Demo traffic (synthetic)", data.generate(3000, seed=seed, noise=0))

    @app.post("/api/upload")
    def upload():
        f = request.files.get("file")
        if not f or not f.filename.lower().endswith(".csv"):
            raise ValueError("Choose a .csv file")
        df = pd.read_csv(f.stream, nrows=MAX_ROWS + 1, encoding_errors="replace")
        if len(df) > MAX_ROWS:
            raise ValueError(f"Limit is {MAX_ROWS:,} rows per scan")
        return save(f.filename[:80], df)

    @app.post("/api/scans/<int:scan_id>/ask")
    def ask(scan_id):
        body = request.get_json(silent=True) or {}
        question = str(body.get("question", "")).strip()[:500]
        if not question:
            raise ValueError("Type a question")
        return jsonify(analyst.ask(question, scan_or_404(scan_id)))

    @app.post("/api/scans/<int:scan_id>/incidents/<int:incident_id>/status")
    def set_status(scan_id, incident_id):
        status = (request.get_json(silent=True) or {}).get("status")
        if status not in STATUSES:
            raise ValueError("Unknown status")
        if not store.set_status(scan_id, incident_id, status):
            abort(404)
        return jsonify(status=status)

    return app
