# JobGuard - Fake Internship & Job Listing Detection Platform

Project for the ABES AI Bootcamp (problem statement #3). Paste a listing, a WhatsApp message or an offer e-mail and JobGuard returns a 0-100 risk score, the exact phrases that triggered each red flag, trust signals, and what the student should do next.

## Run it (Windows / VS Code, same setup as the bootcamp)

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python app.py            # open http://127.0.0.1:5000
python -m pytest -q      # 12 tests
```

### Optional: AI second opinion (Groq, Gemini or xAI Grok)
Copy `.env.example` to `.env`, paste ONE key (Groq is free: https://console.groq.com/keys, or Gemini: https://aistudio.google.com/apikey) and restart. The score then blends rules (65%) and the LLM (35%). Without a key everything still works; if the LLM fails mid-demo the app silently falls back to rules only. Never commit `.env`.

### Optional: LangGraph version
`pip install langgraph` then `python -m detector.graph` runs the same four nodes as a `StateGraph`.

## How it works

```
text ──> extract ──> rules ──> llm (optional) ──> verdict
         e-mails,    red flags   LLM JSON       blend score,
         phones,     + trust     risk + reasons    level, advice
         links       signals
```

| File | Role |
|---|---|
| `detector/extract.py` | regex extraction of e-mails, Indian phone numbers, links |
| `detector/extract_file.py` | extracts text & company hints from uploaded PDF offer letters, DOCX, TXT files |
| `detector/rules.py` | 14 red-flag rules and 5 trust signals, with weights; every hit returns character spans |
| `detector/llm.py` | Groq / Gemini / xAI call (plain `requests`), JSON output, validated and clamped |
| `detector/pipeline.py` | the four nodes + `run()` |
| `detector/graph.py` | same nodes wired as a LangGraph `StateGraph` |
| `app.py` | Flask: `/`, `/api/analyze`, `/api/samples`, `/api/upload`, `/api/sample-pdf`, `/api/health` |
| `static/index.html` | single-page UI with evidence highlighting, file dropzone & OCR support |
| `samples.json` | 3 fake, 1 borderline, 2 genuine listings (all fictional) |

Design choices worth saying out loud:
- **Explainable first.** The rules are deterministic, so the same text always scores the same and each point has evidence. The LLM only adjusts it.
- **Critical flags set a floor of 70.** Asking for money or Aadhaar/OTP can't be averaged away by polite wording.
- **Negation handling.** "No registration fee" does not trigger the fee rule; "NO INTERVIEW" is not counted as a selection process.
- **Prompt-injection aware.** Listing text goes into the LLM prompt as delimited data; the reply is parsed as JSON, score clamped to 0-100, strings truncated, and the UI renders everything with escaping.
- **Graceful degradation.** No key, no network, bad JSON → rules-only result.

## Community database (built from real users)
The site starts with an empty SQLite database (`jobguard.db`, created automatically on first run) and fills it only from people using it:
- every analysed listing is saved once (text redacted: Aadhaar/PAN/OTP/card numbers hidden, phones and e-mails masked);
- **Report as scam / Mark as genuine** buttons store one vote per person per listing;
- phones, e-mails, UPI ids and links are matched against earlier reports; when **2 different people** reported the same contact as a scam, the next listing containing it gets a "reported by other users" red flag (+25) and a warning;
- the **Community Case Files** section shows live stats and the newest user-reported listings.

Built-in demo cases are never saved. Endpoints: `POST /api/report`, `GET /api/stats`, `GET /api/recent`. Code: `detector/store.py`, tests: `tests/test_community.py`. To start fresh, stop the app and delete `jobguard.db`. Set `JOBGUARD_DB=path` to store it elsewhere.

## Deploy on Vercel (with a Postgres database)
Vercel's disk is temporary, so SQLite cannot be used there. With `DATABASE_URL` set, the same code stores everything in Postgres instead.
1. Push the project to GitHub (`.env`, `.venv` and `jobguard.db` stay out; see `.gitignore`).
2. Vercel -> Add New -> Project -> import the repo (Flask is detected from `app.py`).
3. Project -> Storage -> add a Neon Postgres database. It adds `DATABASE_URL` for you.
4. Settings -> Environment Variables: add `GROQ_API_KEY` (a fresh key) and `JOBGUARD_SALT` (any random text).
5. Redeploy, open `/api/health` and check it says `"database": "postgres"`.
Tables are created automatically on first request. Locally, leave `DATABASE_URL` unset and it keeps using `jobguard.db`.

## 3-minute demo script
1. "Students lose money to fake internships every week" - open the app.
2. Click **Try Sample PDF** (or drag & drop a PDF offer letter / paste a WhatsApp screenshot with `Ctrl+V`) → instant text & OCR extraction with auto-detected company name.
3. Click **Data-entry intern (fee scam)** → score 100, point at highlighted `registration fee`, `UPI`, `NO INTERVIEW`.
4. Click **Offer letter asking for Aadhaar** → critical flag on identity data + advice to report on 1930.
5. Click **Cloud engineering intern (genuine)** → score 0, trust signals (company domain, process, no-fee pledge).
6. Click **Paid training, WhatsApp-only** → amber: shows it is not just fake/real.
7. Paste your own message or screenshot from a real group chat. Mention the rules + LLM blend and `graph.py`.

## Likely viva questions
- *Why rules + LLM?* Rules are fast, free, explainable and testable; the LLM catches wording the rules miss. Blending avoids both pure-rule brittleness and pure-LLM opacity.
- *What are the limits?* Regex rules can be evaded by rewording; no live company verification. Next steps: MCA21 / domain-age lookup, a RAG store of reported scams, a Telegram bot front end (reusing the n8n skills from 13 Nov).
- *How did you evaluate it?* 11 pytest cases over labelled samples plus negation and failure-path tests. A larger labelled set would be the next improvement.

## Limitations
Decision aid, not proof. The sample listings and company names are invented. The LLM call and `graph.py` need a key / the `langgraph` package; verify them on your machine before the demo.
