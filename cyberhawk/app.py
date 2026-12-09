"""Web API + dashboard. Local use by default."""
import io
import json
import threading
from pathlib import Path

import pandas as pd
from flask import Flask, Response, abort, jsonify, request
from werkzeug.exceptions import HTTPException

from . import analyst, data, model, report
from .pipeline import analyse
from .store import Store

MAX_ROWS = 100_000
STATUSES = ("New", "In progress", "Resolved", "False alarm")


def _load_or_rebuild(model_dir):
    """Load the model; if it is missing or damaged, set the bad files aside and train a fresh one."""
    try:
        json.loads((model_dir / "metrics.json").read_text())
        return model.Detector.load(model_dir)
    except FileNotFoundError:
        print("No model found. Training one on synthetic data...")
    except Exception as err:
        print(f"The saved model could not be used ({type(err).__name__}). Training a fresh one; "
              "the old files are kept with a .damaged ending.")
        for name in (model.MODEL_FILE, "metrics.json"):
            f = model_dir / name
            if f.exists():
                f.replace(f.with_name(name + ".damaged"))
    model.train_synthetic(model_dir)
    return model.Detector.load(model_dir)


def create_app(model_dir=model.MODEL_DIR, db_path=None, warm=False):
    app = Flask(__name__, static_folder="static")
    app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024
    app.config["TRUSTED_HOSTS"] = ["127.0.0.1", "localhost"]  # blocks DNS rebinding
    model_dir = Path(model_dir)
    detector = _load_or_rebuild(model_dir)
    store = Store(db_path or model_dir / "cyberhawk.db")

    if warm:
        threading.Thread(target=analyst.warm_up, daemon=True).start()

    @app.before_request
    def same_app_only():
        # a custom header cannot be added by another website without a CORS preflight
        if request.method == "POST" and request.headers.get("X-CyberHawk") != "1":
            abort(403, "Missing X-CyberHawk header")

    @app.errorhandler(HTTPException)
    def http_error(err):
        if not request.path.startswith("/api/"):
            return err
        text = {404: "Not found", 405: "Method not allowed",
                413: "File too large (limit 20 MB)"}.get(err.code, err.description)
        return jsonify(error=text), err.code

    @app.errorhandler(Exception)
    def crash(err):
        app.logger.exception("Unhandled error")
        return jsonify(error="Something went wrong while analysing this. The black window has details."), 500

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
        raw = f.stream.read()
        if not raw.strip():
            raise ValueError("The file is empty")
        first = raw[:8192].decode("utf-8", "replace").splitlines()[0]
        sep = max(",;\t|", key=first.count)  # Excel in many countries saves with ; or tabs
        try:
            df = pd.read_csv(io.BytesIO(raw), sep=sep, nrows=MAX_ROWS + 1, encoding_errors="replace")
        except (pd.errors.ParserError, pd.errors.EmptyDataError, UnicodeError):
            raise ValueError("Could not read this file as a CSV table") from None
        if len(df) > MAX_ROWS:
            raise ValueError(f"Limit is {MAX_ROWS:,} rows per scan")
        return save(f.filename[:80], df)

    @app.get("/api/analyst")
    def analyst_status():
        return jsonify(analyst.status())

    @app.get("/api/scans/<int:scan_id>/report.pdf")
    def report_pdf(scan_id):
        pdf = report.build_pdf(scan_or_404(scan_id))
        return Response(pdf, mimetype="application/pdf",
                        headers={"Content-Disposition": f'attachment; filename="cyberhawk_report_{scan_id}.pdf"'})

    @app.post("/api/scans/<int:scan_id>/summary")
    def summary(scan_id):
        return jsonify(analyst.summarize(scan_or_404(scan_id)))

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
