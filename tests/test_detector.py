import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

from detector.pipeline import run

SAMPLES = json.loads((Path(__file__).resolve().parents[1] / "samples.json").read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def no_llm(monkeypatch):
    for k in ("GEMINI_API_KEY", "GROQ_API_KEY", "XAI_API_KEY", "LLM_PROVIDER"):
        monkeypatch.delenv(k, raising=False)


@pytest.mark.parametrize("s", SAMPLES, ids=lambda s: s["id"])
def test_sample_verdicts(s):
    r = run(s["text"], s["company"])
    if s["expected"] == "fake":
        assert r["score"] >= 60, (r["score"], [f["id"] for f in r["flags"]])
    elif s["expected"] == "suspicious":
        assert 30 <= r["score"] < 60, r["score"]
    else:
        assert r["score"] < 30, (r["score"], [f["id"] for f in r["flags"]])


def test_negated_fee_is_not_flagged():
    r = run("Backend intern at Acme Pvt Ltd. There is no registration fee and we never charge any fee. Interview and assessment follow.", "Acme")
    assert "upfront_fee" not in {f["id"] for f in r["flags"]}


def test_critical_flag_sets_floor():
    r = run("Join us as a trainee. Please share your OTP to verify your application at Acme Pvt Ltd with careers@acme.com", "Acme")
    assert r["score"] >= 70


def test_spans_point_at_evidence():
    text = "Pay a registration fee of Rs 500 now."
    r = run(text, "")
    fee = next(f for f in r["flags"] if f["id"] == "upfront_fee")
    s, e = fee["spans"][0]
    assert "registration fee" in text[s:e].lower()


def test_llm_blend(monkeypatch):
    from detector import llm
    monkeypatch.setenv("GEMINI_API_KEY", "x")
    monkeypatch.setattr(llm, "analyse", lambda *a, **k: {"risk_score": 100, "verdict": "fake", "reasons": ["r"], "advice": "Be careful."})
    r = run("Intern role at Acme Pvt Ltd. Responsibilities: build APIs. Requirements: Python. Interview and assessment. careers@acme.com", "Acme")
    assert r["llm"]["risk_score"] == 100
    assert r["score"] > r["rule_score"]


def test_llm_failure_falls_back(monkeypatch):
    import requests
    monkeypatch.setenv("GEMINI_API_KEY", "x")
    monkeypatch.setattr(requests, "post", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("offline")))
    r = run("URGENT HIRING!!! Pay registration fee Rs 999 via UPI. No interview.", "")
    assert r["llm"] is None and r["score"] >= 70


def test_groq_response_parsed(monkeypatch):
    import requests
    monkeypatch.setenv("GROQ_API_KEY", "x")

    class R:
        def raise_for_status(self): pass
        def json(self): return {"choices": [{"message": {"content": '{"risk_score": 90, "verdict": "fake", "reasons": ["asks fee"], "advice": "Do not pay."}'}}]}
    seen = {}
    def fake_post(url, **kw):
        seen["url"] = url; return R()
    monkeypatch.setattr(requests, "post", fake_post)
    r = run("URGENT!!! Pay registration fee Rs 999 via UPI. No interview.", "")
    assert "groq.com" in seen["url"] and r["llm"]["risk_score"] == 90
