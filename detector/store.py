"""Community database: every real scan and every user report is stored here.

Starts empty. It fills only from people using the site:
  scans      one row per distinct listing that was analysed (text is redacted before saving)
  indicators phones / e-mails / UPI ids / domains / company names found in each scan
  reports    "this is a scam" / "this was genuine" votes, one per person per scan

Storage: SQLite file by default (local use). If DATABASE_URL (or POSTGRES_URL) is set, e.g. on Vercel
with Neon/Supabase, the same code runs on Postgres instead. SQL below is written to work on both.

An indicator counts as "known" only when at least MIN_REPORTERS *different* people
reported scans containing it as scams, so one person cannot poison the data alone.
"""
import hashlib
import json
import os
import re
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path

DB_PATH = Path(os.getenv("JOBGUARD_DB") or Path(__file__).resolve().parents[1] / "jobguard.db")
MIN_REPORTERS = 2
_lock = threading.Lock()


def _pg_url() -> str:
    return os.getenv("DATABASE_URL") or os.getenv("POSTGRES_URL") or ""


COMMON_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
  id {id_col},
  created_at BIGINT NOT NULL,
  text_hash TEXT NOT NULL UNIQUE,
  company TEXT NOT NULL DEFAULT '',
  redacted_text TEXT NOT NULL,
  score INTEGER NOT NULL,
  level TEXT NOT NULL,
  flags_json TEXT NOT NULL,
  times_scanned INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS indicators (
  scan_id BIGINT NOT NULL REFERENCES scans(id),
  kind TEXT NOT NULL,
  value TEXT NOT NULL,
  PRIMARY KEY (scan_id, kind, value)
);
CREATE INDEX IF NOT EXISTS idx_ind_value ON indicators(kind, value);
CREATE TABLE IF NOT EXISTS reports (
  scan_id BIGINT NOT NULL REFERENCES scans(id),
  reporter TEXT NOT NULL,
  label TEXT NOT NULL CHECK (label IN ('scam', 'genuine')),
  created_at BIGINT NOT NULL,
  PRIMARY KEY (scan_id, reporter)
);
"""


class _Db:
    """Tiny wrapper so the rest of the code uses one style: execute('... ?', params) -> rows as dicts."""

    def __init__(self, raw, pg: bool):
        self.raw, self.pg = raw, pg

    def execute(self, sql: str, params: tuple = ()):
        if self.pg:
            return self.raw.execute(sql.replace("?", "%s"), params)
        return self.raw.execute(sql, params)


@contextmanager
def _db():
    url = _pg_url()
    if url:
        import psycopg
        from psycopg.rows import dict_row
        raw = psycopg.connect(url, row_factory=dict_row, connect_timeout=8)
    else:
        raw = sqlite3.connect(DB_PATH, timeout=10)
        raw.row_factory = sqlite3.Row
        raw.execute("PRAGMA foreign_keys = ON")
    try:
        yield _Db(raw, bool(url))
        raw.commit()
    except Exception:
        raw.rollback()
        raise
    finally:
        raw.close()


def init() -> None:
    pg = bool(_pg_url())
    id_col = "BIGSERIAL PRIMARY KEY" if pg else "INTEGER PRIMARY KEY AUTOINCREMENT"
    statements = [x.strip() for x in COMMON_SCHEMA.format(id_col=id_col).split(";") if x.strip()]
    with _lock, _db() as db:
        for st in statements:
            db.execute(st)


# ---------- privacy ----------
_PHONE = re.compile(r"(?<![\d])(?:\+?91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?!\d)")
_AADHAAR = re.compile(r"(?<!\d)\d{4}[\s-]?\d{4}[\s-]?\d{4}(?!\d)")
_PAN = re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")
_CARD = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
_OTP = re.compile(r"(\botp\b[^\d\n]{0,25})(\d{4,8})", re.I)
_EMAIL = re.compile(r"([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")


def mask_phone(p: str) -> str:
    d = re.sub(r"\D", "", p)[-10:]
    return d[:3] + "•••••" + d[-2:] if len(d) == 10 else "•••••"


def redact(text: str) -> str:
    """Hide anything that could identify a student; scammer contact details are kept only in the
    indicators table and shown masked everywhere they are displayed publicly."""
    t = _OTP.sub(lambda m: m.group(1) + "••••", text)
    t = _AADHAAR.sub("[ID-NUMBER]", t)
    t = _PAN.sub("[PAN]", t)
    t = _CARD.sub("[NUMBER]", t)
    t = _PHONE.sub(lambda m: mask_phone(m.group(0)), t)
    t = _EMAIL.sub(lambda m: m.group(1) + "***@" + m.group(2), t)
    return t[:1500]


# ---------- indicators ----------
_UPI = re.compile(r"\b[\w.-]{2,}@(?:ybl|ibl|axl|paytm|oksbi|okaxis|okhdfcbank|okicici|upi|apl|sbi|hdfcbank|icici|axisbank|barodampay|postbank|fbl|jupiter|slice)\b", re.I)


# Shared platforms: seeing them in a scam says nothing about the scammer, so they are never indicators.
GENERIC_DOMAINS = {"wa.me", "t.me", "bit.ly", "tinyurl.com", "cutt.ly", "rb.gy", "is.gd", "tiny.cc", "t.co", "shorturl.at",
                   "linkedin.com", "naukri.com", "internshala.com", "wellfound.com", "google.com", "forms.gle",
                   "docs.google.com", "drive.google.com", "gmail.com", "youtube.com", "facebook.com", "instagram.com"}


def indicators_from(entities: dict, company: str = "") -> list[tuple[str, str]]:
    out = set()
    for p in entities.get("phones", []):
        d = re.sub(r"\D", "", p["value"])[-10:]
        if len(d) == 10:
            out.add(("phone", d))
    for e in entities.get("emails", []):
        v = e["value"].lower()
        out.add(("upi" if _UPI.fullmatch(v) else "email", v))
    for u in entities.get("urls", []):
        host = re.sub(r"^(?:https?://)?(?:www\.)?", "", u["value"].lower()).split("/")[0]
        if host and "." in host and host not in GENERIC_DOMAINS:
            out.add(("domain", host))
    c = re.sub(r"\s+", " ", company.strip().lower())
    if len(c) >= 4:
        out.add(("company", c))
    return sorted(out)


def display_value(kind: str, value: str) -> str:
    if kind == "phone":
        return mask_phone(value)
    return value


def reporter_id(ip: str, ua: str) -> str:
    salt = os.getenv("JOBGUARD_SALT", "jobguard-local")
    return hashlib.sha256(f"{salt}|{ip}|{ua}".encode()).hexdigest()[:20]


# ---------- writes ----------
def save_scan(text: str, company: str, result: dict) -> int:
    """Store (or re-use) the scan; returns its id. Same listing scanned twice is one row."""
    norm = re.sub(r"\s+", " ", text.strip().lower())
    h = hashlib.sha256(norm.encode()).hexdigest()
    flags = [{"id": f["id"], "label": f["label"]} for f in result["flags"]]
    inds = indicators_from(result["entities"], company)
    with _lock, _db() as db:
        row = db.execute(
            "INSERT INTO scans (created_at, text_hash, company, redacted_text, score, level, flags_json) "
            "VALUES (?,?,?,?,?,?,?) ON CONFLICT (text_hash) DO NOTHING RETURNING id",
            (int(time.time()), h, company[:120], redact(text), int(result["score"]), result["level"], json.dumps(flags))).fetchone()
        if row is None:  # already stored: count the repeat scan
            row = db.execute("SELECT id FROM scans WHERE text_hash = ?", (h,)).fetchone()
            db.execute("UPDATE scans SET times_scanned = times_scanned + 1 WHERE id = ?", (row["id"],))
            return int(row["id"])
        sid = int(row["id"])
        for k, v in inds:
            db.execute("INSERT INTO indicators (scan_id, kind, value) VALUES (?,?,?) ON CONFLICT DO NOTHING", (sid, k, v))
        return sid


def add_report(scan_id: int, label: str, reporter: str) -> bool:
    if label not in ("scam", "genuine"):
        return False
    with _lock, _db() as db:
        if not db.execute("SELECT 1 AS x FROM scans WHERE id = ?", (scan_id,)).fetchone():
            return False
        db.execute(
            "INSERT INTO reports (scan_id, reporter, label, created_at) VALUES (?,?,?,?) "
            "ON CONFLICT (scan_id, reporter) DO UPDATE SET label = excluded.label, created_at = excluded.created_at",
            (scan_id, reporter, label, int(time.time())))
    return True


# ---------- reads ----------
def lookup(inds: list[tuple[str, str]], exclude_scan: int | None = None) -> list[dict]:
    """For each indicator, how many different people reported it as scam / genuine, and in how many scans."""
    out = []
    skip = -1 if exclude_scan is None else exclude_scan
    with _db() as db:
        for kind, value in inds:
            row = db.execute(
                """SELECT COUNT(DISTINCT i.scan_id) AS scans,
                          COUNT(DISTINCT CASE WHEN r.label = 'scam' THEN r.reporter END) AS scam,
                          COUNT(DISTINCT CASE WHEN r.label = 'genuine' THEN r.reporter END) AS genuine
                   FROM indicators i LEFT JOIN reports r ON r.scan_id = i.scan_id
                   WHERE i.kind = ? AND i.value = ? AND i.scan_id <> ?""",
                (kind, value, skip)).fetchone()
            scans, scam, genuine = int(row["scans"]), int(row["scam"]), int(row["genuine"])
            if scans or scam or genuine:
                out.append({"kind": kind, "value": display_value(kind, value), "scans": scans,
                            "scam_reports": scam, "genuine_reports": genuine,
                            "known": scam >= MIN_REPORTERS and scam > genuine})
    return out


def scan_votes(scan_id: int) -> dict:
    with _db() as db:
        row = db.execute(
            """SELECT COALESCE(SUM(CASE WHEN label = 'scam' THEN 1 ELSE 0 END), 0) AS scam,
                      COALESCE(SUM(CASE WHEN label = 'genuine' THEN 1 ELSE 0 END), 0) AS genuine
               FROM reports WHERE scan_id = ?""", (scan_id,)).fetchone()
    return {"scam": int(row["scam"]), "genuine": int(row["genuine"])}


def my_vote(scan_id: int, reporter: str) -> str | None:
    with _db() as db:
        row = db.execute("SELECT label FROM reports WHERE scan_id = ? AND reporter = ?", (scan_id, reporter)).fetchone()
    return row["label"] if row else None


def stats() -> dict:
    with _db() as db:
        one = lambda sql: int(db.execute(sql).fetchone()["n"])  # noqa: E731
        scans = one("SELECT COUNT(*) AS n FROM scans")
        total_checks = one("SELECT COALESCE(SUM(times_scanned), 0) AS n FROM scans")
        scam = one("SELECT COUNT(*) AS n FROM reports WHERE label = 'scam'")
        genuine = one("SELECT COUNT(*) AS n FROM reports WHERE label = 'genuine'")
        flagged = one("SELECT COUNT(*) AS n FROM scans WHERE level = 'red'")
        repeat = one("""SELECT COUNT(*) AS n FROM (
                          SELECT kind, value FROM indicators WHERE kind <> 'company'
                          GROUP BY kind, value HAVING COUNT(DISTINCT scan_id) >= 2) t""")
        counts: dict[str, dict] = {}
        for row in db.execute("SELECT flags_json FROM scans").fetchall():
            for f in json.loads(row["flags_json"]):
                d = counts.setdefault(f["id"], {"id": f["id"], "label": f["label"], "count": 0})
                d["count"] += 1
    top = sorted(counts.values(), key=lambda d: -d["count"])[:5]
    return {"total_checks": total_checks, "distinct_listings": scans, "flagged_high_risk": flagged,
            "scam_reports": scam, "genuine_reports": genuine, "repeat_indicators": repeat, "top_flags": top}


def recent_reported(limit: int = 6) -> list[dict]:
    """Newest listings that at least one person has labelled, for the public case-file feed."""
    with _db() as db:
        rows = db.execute(
            """SELECT s.id, s.created_at, s.company, s.redacted_text, s.score, s.level,
                      SUM(CASE WHEN r.label = 'scam' THEN 1 ELSE 0 END) AS scam,
                      SUM(CASE WHEN r.label = 'genuine' THEN 1 ELSE 0 END) AS genuine,
                      MAX(r.created_at) AS last_report
               FROM scans s JOIN reports r ON r.scan_id = s.id
               GROUP BY s.id, s.created_at, s.company, s.redacted_text, s.score, s.level
               ORDER BY last_report DESC LIMIT ?""", (limit,)).fetchall()
    return [{"id": int(r["id"]), "company": r["company"], "text": r["redacted_text"], "score": r["score"], "level": r["level"],
             "scam": int(r["scam"]), "genuine": int(r["genuine"]), "created_at": r["created_at"]} for r in rows]
