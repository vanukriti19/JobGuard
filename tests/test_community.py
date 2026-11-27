import os
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("JOBGUARD_DB", str(Path(tempfile.mkdtemp()) / "import.db"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

from detector import store

SCAM = ("URGENT HIRING data entry intern. Pay refundable registration fee of Rs 999 via UPI. "
        "No interview. Contact WhatsApp only +91 98765 43210 or mail hr.jobs@gmail.com")


@pytest.fixture()
def client(tmp_path, monkeypatch):
    for k in ("GEMINI_API_KEY", "GROQ_API_KEY", "XAI_API_KEY", "LLM_PROVIDER"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(store, "DB_PATH", tmp_path / "t.db")
    store.init()
    if store._pg_url():  # running the suite against Postgres: start every test from empty tables
        with store._db() as db:
            db.execute("TRUNCATE reports, indicators, scans RESTART IDENTITY")
    import app as app_module
    app_module.app.config["TESTING"] = True
    return app_module.app.test_client()


def as_user(client, n):
    """Different 'people' are different IP/user-agent pairs."""
    return {"environ_overrides": {"REMOTE_ADDR": f"10.0.0.{n}"}, "headers": {"User-Agent": f"ua{n}"}}


def analyse(client, n, text=SCAM):
    return client.post("/api/analyze", json={"text": text}, **as_user(client, n)).get_json()


def test_database_starts_empty(client):
    s = client.get("/api/stats").get_json()
    assert s["total_checks"] == 0 and s["scam_reports"] == 0
    assert client.get("/api/recent").get_json() == []


def test_scan_is_saved_once_and_counted(client):
    a = analyse(client, 1)
    b = analyse(client, 2)
    assert a["community"]["scan_id"] == b["community"]["scan_id"]
    s = client.get("/api/stats").get_json()
    assert s["distinct_listings"] == 1 and s["total_checks"] == 2


def test_sample_listings_are_not_saved(client):
    import json
    sample = json.loads((Path(__file__).resolve().parents[1] / "samples.json").read_text(encoding="utf-8"))[0]
    r = client.post("/api/analyze", json={"text": sample["text"], "company": sample["company"]}).get_json()
    assert r["community"]["scan_id"] is None
    assert client.get("/api/stats").get_json()["total_checks"] == 0


def test_report_and_recent_feed(client):
    sid = analyse(client, 1)["community"]["scan_id"]
    r = client.post("/api/report", json={"scan_id": sid, "label": "scam"}, **as_user(client, 1))
    assert r.status_code == 200 and r.get_json()["votes"]["scam"] == 1
    feed = client.get("/api/recent").get_json()
    assert feed[0]["scam"] == 1
    assert "98765 43210" not in feed[0]["text"] and "hr.jobs@gmail.com" not in feed[0]["text"]  # contacts masked


def test_same_person_cannot_vote_twice(client):
    sid = analyse(client, 1)["community"]["scan_id"]
    for _ in range(3):
        client.post("/api/report", json={"scan_id": sid, "label": "scam"}, **as_user(client, 1))
    assert client.get("/api/stats").get_json()["scam_reports"] == 1


def test_bad_report_rejected(client):
    assert client.post("/api/report", json={"scan_id": 999, "label": "scam"}).status_code == 400
    assert client.post("/api/report", json={"scan_id": "x", "label": "scam"}).status_code == 400
    sid = analyse(client, 1)["community"]["scan_id"]
    assert client.post("/api/report", json={"scan_id": sid, "label": "hack"}).status_code == 400


def test_known_scam_contact_raises_score(client):
    first = analyse(client, 1)
    sid = first["community"]["scan_id"]
    client.post("/api/report", json={"scan_id": sid, "label": "scam"}, **as_user(client, 1))
    one_vote = analyse(client, 9, SCAM + " Hurry.")          # new listing, same phone: only 1 reporter so far
    assert not one_vote["community"]["known"]
    client.post("/api/report", json={"scan_id": sid, "label": "scam"}, **as_user(client, 2))
    later = analyse(client, 9, SCAM + " Apply today.")       # 2 different reporters -> known
    assert later["community"]["known"]
    assert any(f["id"] == "community_reported" for f in later["flags"])
    assert later["score"] >= one_vote["score"]
    assert later["community"]["matches"][0]["value"] != "9876543210"  # shown masked


def test_redaction_hides_identity_numbers():
    t = store.redact("Send Aadhaar 1234 5678 9012 and PAN ABCDE1234F, OTP is 482913, call 9876543210")
    assert "1234 5678 9012" not in t and "ABCDE1234F" not in t and "482913" not in t and "9876543210" not in t


def test_database_failure_does_not_break_analysis(client, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("db down")
    monkeypatch.setattr(store, "save_scan", boom)
    r = client.post("/api/analyze", json={"text": SCAM})
    assert r.status_code == 200
    body = r.get_json()
    assert body["score"] >= 60 and body["community"]["offline"] is True
