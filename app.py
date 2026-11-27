import json
import os
from pathlib import Path

from dotenv import load_dotenv
from flask import Flask, jsonify, request

load_dotenv()

from detector import llm, store
from detector.extract_file import extract_file_content
from detector.pipeline import run  # noqa: E402  (after load_dotenv so the API key is visible)

ROOT = Path(__file__).parent
app = Flask(__name__, static_folder=str(ROOT / "static"), static_url_path="/static")
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024
SAMPLES = json.loads((ROOT / "samples.json").read_text(encoding="utf-8"))
try:
    store.init()  # community database: SQLite file locally, Postgres when DATABASE_URL is set; created empty on first run
except Exception as exc:  # the detector keeps working even if the database is down
    print("JobGuard: community database unavailable:", exc)


def _norm(t: str) -> str:
    return " ".join(t.lower().split())


def _sample_texts() -> set:
    """Built-in demo listings are never saved, so the database only holds real user submissions."""
    texts = {_norm(x["text"]) for x in SAMPLES}
    try:
        pdf = ROOT / "samples" / "fake_offer_letter.pdf"
        if pdf.exists():
            texts.add(_norm(extract_file_content(pdf.name, pdf.read_bytes())["text"]))
        wa = ROOT / "samples" / "whatsapp_job_forward.txt"
        if wa.exists():
            texts.add(_norm(wa.read_text(encoding="utf-8", errors="replace")))
    except Exception:
        pass
    return texts


SAMPLE_TEXTS = _sample_texts()


def _client_ip() -> str:
    # On Vercel every request arrives through a proxy, so the real visitor IP is in X-Forwarded-For.
    # Only trusted there: running locally, that header could be faked to vote many times.
    if os.getenv("VERCEL"):
        fwd = request.headers.get("X-Forwarded-For", "")
        if fwd:
            return fwd.split(",")[0].strip()
    return request.remote_addr or ""


def _reporter() -> str:
    return store.reporter_id(_client_ip(), request.headers.get("User-Agent", ""))


def _apply_community(result: dict, text: str, company: str) -> dict:
    try:
        return _apply_community_inner(result, text, company)
    except Exception as exc:  # database down: still return the normal analysis
        print("JobGuard: community lookup failed:", exc)
        result["community"] = {"scan_id": None, "matches": [], "known": False, "my_vote": None,
                               "votes": {"scam": 0, "genuine": 0}, "offline": True}
        return result


def _apply_community_inner(result: dict, text: str, company: str) -> dict:
    """Save the scan, look up what other users reported about its phones / e-mails / UPI ids / links,
    and raise the score when a contact was reported as a scam by at least 2 different people."""
    if _norm(text[:8000]) in SAMPLE_TEXTS:
        result["community"] = {"scan_id": None, "matches": [], "known": False, "my_vote": None, "votes": {"scam": 0, "genuine": 0}}
        return result
    sid = store.save_scan(text[:8000], company, result)
    matches = store.lookup(store.indicators_from(result["entities"], company), exclude_scan=sid)
    known = [m for m in matches if m["known"] and m["kind"] != "company"]
    if known:
        worst = max(known, key=lambda m: m["scam_reports"])
        result["flags"].append({
            "id": "community_reported", "label": "Contact details reported as a scam by other users", "weight": 25,
            "severity": "high", "spans": [],
            "why": f"{worst['kind'].capitalize()} {worst['value']} was reported as a scam by {worst['scam_reports']} different people on JobGuard."})
        result["flags"].sort(key=lambda f: -f["weight"])
        result["score"] = min(100, result["score"] + 25)
        s = result["score"]
        result["verdict"], result["level"] = (("High risk - likely fake", "red") if s >= 60 else
                                              ("Suspicious - verify before you proceed", "amber") if s >= 30 else
                                              ("Looks genuine - still verify the company", "green"))
        result["advice"].insert(0, "Other JobGuard users already reported this contact as a scam. Do not engage with it.")
    result["community"] = {"scan_id": sid, "matches": matches, "known": bool(known),
                           "my_vote": store.my_vote(sid, _reporter()), "votes": store.scan_votes(sid)}
    return result


@app.get("/")
def index():
    return app.send_static_file("index.html")


@app.get("/api/samples")
def samples():
    return jsonify(SAMPLES)


@app.get("/api/sample-pdf")
def sample_pdf():
    pdf_path = ROOT / "samples" / "fake_offer_letter.pdf"
    if pdf_path.exists():
        return app.response_class(pdf_path.read_bytes(), mimetype="application/pdf")
    return jsonify({"error": "Sample PDF not found"}), 404


@app.get("/api/health")
def health():
    return jsonify({"ok": True, "llm_enabled": bool(llm.provider()), "provider": llm.provider(),
                    "database": "postgres" if store._pg_url() else "sqlite"})


@app.post("/api/upload")
def upload():
    if "file" not in request.files:
        return jsonify({"error": "No file uploaded. Please attach a document or photo."}), 400
    file = request.files["file"]
    if not file.filename:
        return jsonify({"error": "Empty filename."}), 400
    try:
        content = file.read()
        res = extract_file_content(file.filename, content)
        return jsonify(res)
    except Exception as e:
        return jsonify({"error": f"Failed to extract document: {str(e)}"}), 400


@app.post("/api/analyze")
def analyze():
    data = request.get_json(silent=True) or {}
    text = str(data.get("text", "")).strip()
    if len(text) < 20:
        return jsonify({"error": "Paste the full listing text (at least a couple of sentences)."}), 400
    company = str(data.get("company", "")).strip()
    return jsonify(_apply_community(run(text, company), text, company))


@app.post("/api/report")
def report():
    data = request.get_json(silent=True) or {}
    try:
        sid = int(data.get("scan_id"))
    except (TypeError, ValueError):
        return jsonify({"error": "Analyse a listing first, then report it."}), 400
    if not store.add_report(sid, str(data.get("label", "")), _reporter()):
        return jsonify({"error": "Could not save the report."}), 400
    return jsonify({"ok": True, "my_vote": store.my_vote(sid, _reporter()), "votes": store.scan_votes(sid), "stats": store.stats()})


@app.get("/api/stats")
def stats():
    return jsonify(store.stats())


@app.get("/api/recent")
def recent():
    return jsonify(store.recent_reported(6))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.getenv("PORT", 5000)), debug=False)
