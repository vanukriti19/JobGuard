"""Rule-based red-flag engine.

Each rule looks for a scam signal in the listing text and returns the exact
character spans that triggered it, so the UI can highlight the evidence.
Positive (trust) signals reduce the score. Everything here is deterministic,
so the same listing always gives the same result and every point is explainable.
"""
import re

FREE_EMAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "yahoo.in", "outlook.com", "hotmail.com",
    "rediffmail.com", "proton.me", "protonmail.com", "icloud.com", "live.com",
    "ymail.com", "aol.com",
}
SHORTENERS = ("bit.ly", "tinyurl.com", "cutt.ly", "rb.gy", "is.gd", "tiny.cc", "t.co", "shorturl.at")
NEGATION = re.compile(r"\b(no|not|never|zero|without|nahi|nil|don'?t|doesn'?t)\b", re.I)

# (id, label, weight, severity, explanation, [regex patterns], check_negation)
RED_RULES = [
    ("upfront_fee", "Asks you to pay a fee", 40, "critical",
     "Real employers never charge candidates. Registration, security or training "
     "'fees' are the #1 sign of an internship/job scam.",
     [r"\b(registration|security|training|processing|joining|refundable|verification|kit|onboarding|application|admin|document|laptop|certificate)\s+(fee|fees|charge|charges|deposit|amount)\b",
      r"\b(pay|deposit|transfer|send)\s+(rs\.?|₹|inr)?\s*\d[\d,]*\s*(/-)?\s*(to|for|as|towards|only)\b",
      r"(rs\.?|₹|inr)\s*\d[\d,]*\s*(/-)?\s*(is\s+)?(refundable|registration|security)"],
     True),
    ("payment_channel", "Payment via UPI / wallet / QR", 15, "high",
     "Asking for money through UPI, Paytm or a QR code is a payment-scam pattern.",
     [r"\b(pay|send|transfer|deposit|scan)\b[^.\n]{0,75}\b(upi|paytm|phonepe|gpay|google pay|bank transfer|qr code)\b"],
     True),
    ("sensitive_info", "Asks for Aadhaar / PAN / bank details / OTP up front", 28, "critical",
     "Identity or banking details should only be collected after a verified offer, "
     "never in the application message. OTPs must never be shared.",
     [r"\b(send|share|submit|provide|upload|whatsapp)\b[^.\n]{0,50}\b(aadhaar|aadhar|pan( card)?|bank (account|details)|passbook|cvv|atm pin|password)\b",
      r"\botp\b"],
     True),
    ("chat_only_contact", "Contact only via WhatsApp / Telegram", 15, "high",
     "Legitimate companies recruit through official emails and career portals, not personal chat apps.",
     [r"\b(whatsapp|telegram|signal)\b[^.\n]{0,40}\b(only|apply|contact|dm|message|number|group|link)\b",
      r"\b(apply|contact|message|dm|reach|join)\b[^.\n]{0,40}\b(whatsapp|telegram)\b",
      r"\bwa\.me/\S+", r"\bt\.me/\S+"],
     False),
    ("no_interview", "Guaranteed selection / no interview", 18, "high",
     "Real hiring involves screening. 'No interview' and 'guaranteed' promises are bait.",
     [r"\bno\s+interview\b", r"\bdirect\s+(selection|joining|offer)\b", r"\binstant\s+(offer|joining|selection)\b",
      r"\bwithout\s+(any\s+)?(interview|test|experience|skills)\b", r"\b100\s?%\s*(selection|placement|job|guarantee\w*)\b",
      r"\bguaranteed\s+(job|placement|selection|income|offer)\b", r"\bselected\s+without\b"],
     False),
    ("urgency", "Artificial urgency / pressure", 10, "medium",
     "Scammers rush you so you don't verify anything.",
     [r"\b(urgent(ly)?\s+hiring|hurry|limited\s+(seats|slots|vacancies)|last\s+(date|chance)|apply\s+(now|immediately|today)\b|within\s+24\s*hours|offer\s+(expires|valid)|only\s+\d+\s+(seats|slots|vacancies)\s+(left|remaining))"],
     False),
    ("easy_task", "'Too easy' work (data entry, typing, likes, tasks)", 16, "high",
     "Task-based earning jobs (typing, form filling, liking videos) are a common work-from-home scam format.",
     [r"\bdata\s+entry\b", r"\btyping\s+(job|work)\b", r"\bform\s+filling\b", r"\bcopy[\s-]*paste\b",
      r"\blike\s+(and|&)\s+(subscribe|share)\b", r"\bwatch\s+(videos?|ads?)\b", r"\btask[\s-]*based\b",
      r"\bwork\s+from\s+(home|mobile)\b[^.\n]{0,60}\b(anyone|no\s+experience|any\s+qualification)\b"],
     False),
    ("short_link", "Shortened / masked link", 8, "medium",
     "Shortened links hide where you are really going.",
     [r"\b(" + "|".join(re.escape(s) for s in SHORTENERS) + r")/\S+"],
     False),
]

GREEN_RULES = [
    ("clear_process", "Describes a selection process", -8,
     "Mentions interviews, assessments or shortlisting.",
     [r"\b(interview|shortlist(ed|ing)?|technical\s+round|hr\s+round|assessment|screening)\b"]),
    ("defined_role", "Clear role details", -8,
     "Lists responsibilities / requirements / eligibility.",
     [r"\b(responsibilit(y|ies)|requirements?|qualifications?|eligibility|skills?\s+required|what\s+you('|’)ll\s+do)\b"]),
    ("no_fee_pledge", "States that no fee is charged", -10,
     "Explicit no-fee statement (still verify - scammers sometimes copy this line).",
     [r"\b(no|never|zero)\s+(registration\s+|application\s+|any\s+)?(fee|fees|payment|money)\b",
      r"\bwe\s+(never|do\s+not|don'?t)\s+(ask|charge|collect)[^.\n]{0,30}(money|fee|payment)"]),
    ("career_page", "Points to an official careers / reputable job portal", -6,
     "Applications go through a careers page or an established portal.",
     [r"\b(careers?|jobs)\.[a-z0-9-]+\.[a-z.]+", r"[a-z0-9-]+\.[a-z.]+/(careers?|jobs)\b",
      r"\blinkedin\.com/jobs\b", r"\binternshala\.com\b", r"\bnaukri\.com\b", r"\bwellfound\.com\b"]),
]

PERIOD_TO_MONTH = {"hour": 160, "hr": 160, "day": 26, "week": 4, "month": 1, "mo": 1, "year": 1 / 12, "annum": 1 / 12, "yr": 1 / 12}
MONEY = re.compile(
    r"(?:rs\.?|₹|inr)\s*(\d[\d,]*(?:\.\d+)?)\s*(k|lakhs?|lpa)?(?:\s*(?:-|–|to)\s*(?:rs\.?|₹|inr)?\s*(\d[\d,]*)\s*(k|lakhs?|lpa)?)?"
    r"(?:\s*(?:/-)?\s*(?:/|per|a|each|every)\s*(hour|hr|day|week|month|mo|year|annum|yr)\b)?", re.I)


def _amount(num: str, unit: str | None) -> float:
    v = float(num.replace(",", ""))
    unit = (unit or "").lower()
    if unit == "k":
        v *= 1_000
    elif unit.startswith("lakh") or unit == "lpa":
        v *= 100_000
    return v


def parse_money(text: str):
    """Return [{'monthly': float, 'span': (s, e), 'raw': str}] for every rupee amount with a period."""
    out = []
    for m in MONEY.finditer(text):
        period = m.group(5)
        if not period:
            continue
        high = _amount(m.group(3) or m.group(1), m.group(4) or m.group(2))
        out.append({"monthly": high * PERIOD_TO_MONTH[period.lower()], "span": m.span(), "raw": m.group(0).strip()})
    return out


def _negated(text: str, start: int) -> bool:
    window = text[max(0, start - 25):start]
    return bool(NEGATION.search(window))


def _spans(text, patterns, check_negation):
    spans = []
    for p in patterns:
        for m in re.finditer(p, text, re.I):
            if check_negation and _negated(text, m.start()):
                continue
            spans.append((m.start(), m.end()))
    return spans


def evaluate(text: str, company: str, entities: dict) -> dict:
    flags, signals = [], []
    low = text

    for rid, label, weight, sev, why, patterns, neg in RED_RULES:
        spans = _spans(low, patterns, neg)
        if spans:
            flags.append({"id": rid, "label": label, "weight": weight, "severity": sev,
                          "why": why, "spans": spans[:6]})

    # free e-mail domain used for 'HR'
    free = [e for e in entities["emails"] if e["domain"] in FREE_EMAIL_DOMAINS]
    if free:
        flags.append({"id": "free_email", "label": "Recruiter uses a free e-mail address (Gmail/Yahoo…)", "weight": 12,
                      "severity": "medium", "why": "Companies recruit from their own domain, not a personal mailbox.",
                      "spans": [e["span"] for e in free][:4]})

    # company vs e-mail-domain mismatch / match
    corp = [e for e in entities["emails"] if e["domain"] not in FREE_EMAIL_DOMAINS]
    tokens = [t for t in re.split(r"[^a-z0-9]+", company.lower()) if len(t) >= 4 and t not in ("private", "limited", "technologies", "solutions", "services", "global", "India")]
    if company.strip() and corp:
        if any(any(t in e["domain"] for t in tokens) for e in corp):
            signals.append({"id": "official_email", "label": "E-mail domain matches the company", "weight": -12,
                            "why": "The recruiter writes from the company's own domain.",
                            "spans": [e["span"] for e in corp][:2]})
        elif tokens:
            flags.append({"id": "domain_mismatch", "label": "E-mail domain doesn't match the company name", "weight": 12,
                          "severity": "medium", "why": "Look-alike or unrelated domains are used to impersonate companies.",
                          "spans": [e["span"] for e in corp][:2]})
    elif corp and not company.strip():
        signals.append({"id": "official_email", "label": "Uses a company e-mail domain", "weight": -6,
                        "why": "Not a free mailbox - but verify the domain yourself.", "spans": [e["span"] for e in corp][:2]})

    # unrealistic pay
    for amt in parse_money(text):
        intern = re.search(r"\b(intern|internship|trainee|fresher)\b", text, re.I)
        per_short = re.search(r"/\s*(day|week|hour|hr)|per\s+(day|week|hour|hr)", amt["raw"], re.I)
        if (intern and amt["monthly"] >= 50_000) or (per_short and amt["monthly"] >= 100_000) or amt["monthly"] >= 250_000:
            flags.append({"id": "unrealistic_pay", "label": "Unrealistically high pay",
                          "weight": 18, "severity": "high",
                          "why": f"≈ ₹{int(amt['monthly']):,}/month equivalent for an entry-level or easy role is far above market rates.",
                          "spans": [amt["span"]]})
            break

    # shouting / emoji spam
    letters = [c for c in text if c.isalpha()]
    caps = sum(c.isupper() for c in letters) / len(letters) if letters else 0
    emojis = len(re.findall(r"[\U0001F300-\U0001FAFF☀-➿]", text))
    if re.search(r"[!]{3,}", text) or (len(letters) > 80 and caps > 0.4) or emojis >= 8:
        flags.append({"id": "spammy_style", "label": "Spammy style (CAPS, !!!, emoji overload)", "weight": 6,
                      "severity": "low", "why": "Professional postings are written calmly and precisely.", "spans": []})

    # vague company
    if not company.strip() and not re.search(r"\b(pvt\.?|private|ltd\.?|limited|llp|inc\.?|corp|university|institute|labs?)\b", text, re.I) and not entities["urls"] and not corp:
        flags.append({"id": "vague_company", "label": "No identifiable company", "weight": 8, "severity": "medium",
                      "why": "No company name, website or legal entity is mentioned.", "spans": []})

    for rid, label, weight, why, patterns in GREEN_RULES:
        spans = _spans(low, patterns, rid == "clear_process")  # 'NO interview' is not a process
        if rid == "defined_role" and len(spans) < 2:
            continue
        if spans and not (rid == "no_fee_pledge" and any(f["id"] == "upfront_fee" for f in flags)):
            signals.append({"id": rid, "label": label, "weight": weight, "why": why, "spans": spans[:4]})

    sig_ids = {s["id"] for s in signals}
    if not ({"clear_process", "defined_role"} & sig_ids):
        flags.append({"id": "thin_listing", "label": "No role details or selection process", "weight": 8,
                      "severity": "low", "why": "A real posting explains the work, requirements and how you will be selected.",
                      "spans": []})

    return {"flags": flags, "signals": signals}


def score(result: dict) -> int:
    raw = sum(f["weight"] for f in result["flags"]) + sum(s["weight"] for s in result["signals"])
    value = max(0, min(100, raw))
    if any(f["severity"] == "critical" for f in result["flags"]):
        value = max(value, 70)  # asking for money / identity data is never "mostly fine"
    return value
