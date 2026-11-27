"""Pull structured details (e-mails, phones, links, money) out of the raw listing."""
import re

EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
PHONE = re.compile(r"(?<![\d])(?:\+?91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?!\d)")
URL = re.compile(r"(?:https?://|www\.)[^\s)>,]+|\b[a-z0-9-]+\.(?:com|in|co\.in|org|net|io|ac\.in|edu)(?:/[^\s)>,]*)?", re.I)


def extract_entities(text: str) -> dict:
    emails = [{"value": m.group(0), "domain": m.group(1).lower(), "span": m.span()} for m in EMAIL.finditer(text)]
    email_spans = [e["span"] for e in emails]
    urls = []
    for m in URL.finditer(text):
        if any(s <= m.start() < e for s, e in email_spans):
            continue  # domain part of an e-mail address, not a link
        urls.append({"value": m.group(0), "span": m.span()})
    phones = [{"value": m.group(0).strip(), "span": m.span()} for m in PHONE.finditer(text)]
    return {"emails": emails, "phones": phones, "urls": urls}
