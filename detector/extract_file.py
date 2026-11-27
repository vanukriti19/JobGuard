"""Extract text and metadata from uploaded files (PDF, DOCX, TXT, and Images)."""
from io import BytesIO
import os
from pathlib import Path
import re
import xml.etree.ElementTree as ET
import zipfile


def extract_from_pdf(stream: bytes) -> tuple[str, int]:
    """Extract text from PDF using pypdf."""
    from pypdf import PdfReader
    reader = PdfReader(BytesIO(stream))
    pages = []
    for page in reader.pages:
        txt = (page.extract_text() or "").strip()
        if txt:
            pages.append(txt)
    return "\n\n".join(pages), len(reader.pages)


def extract_from_docx(stream: bytes) -> str:
    """Extract text from docx using standard library zipfile + xml.etree (zero C-extension dependencies)."""
    with zipfile.ZipFile(BytesIO(stream)) as z:
        if "word/document.xml" not in z.namelist():
            return ""
        xml_content = z.read("word/document.xml")
        tree = ET.fromstring(xml_content)
        paragraphs = []
        for p in tree.iter("{http://schemas.openxmlformats.org/wordprocessingml/2006/main}p"):
            texts = [
                node.text for node in p.iter("{http://schemas.openxmlformats.org/wordprocessingml/2006/main}t")
                if node.text
            ]
            if texts:
                paragraphs.append("".join(texts))
        return "\n".join(paragraphs)


def extract_from_txt(stream: bytes) -> str:
    """Decode raw text bytes across multiple common encodings."""
    for enc in ("utf-8", "utf-16", "latin-1", "cp1252"):
        try:
            return stream.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return stream.decode("utf-8", errors="replace")


def detect_company_hint(text: str) -> str:
    """Attempt to detect company name from prominent header lines."""
    for line in text.splitlines()[:15]:
        line = line.strip()
        if not line:
            continue
        # e.g. "Company: Nexora Technologies" or "Organization: Finvista Pvt Ltd"
        m = re.search(r"^(?:company|organization|employer|firm|from)\s*[:\-]\s*(.+)$", line, re.I)
        if m:
            clean = m.group(1).strip()
            if 3 <= len(clean) <= 80:
                return clean

        # Strip prefixes like "OFFER LETTER - ", "APPOINTMENT LETTER - ", "INTERNSHIP AT "
        clean_line = re.sub(r"^(?:offer|appointment|selection)?\s*(?:letter|certificate|contract)?\s*[:\-\u2013\u2014|]\s*", "", line, flags=re.I).strip()

        # e.g. "Nexora Technologies Pvt Ltd" or "Acme Solutions Ltd"
        m_corp = re.search(
            r"\b([A-Z0-9][A-Za-z0-9&.,\s]{2,45}\s+(?:Pvt\.?|Private|Ltd\.?|Limited|LLP|Inc\.?|Technologies|Solutions|Corporation|Labs?))\b",
            clean_line,
            re.I
        )
        if m_corp:
            candidate = m_corp.group(1).strip()
            if candidate and not candidate.lower().startswith(("the", "dear", "subject", "offer", "internship")):
                return candidate

    return ""


def extract_file_content(filename: str, stream: bytes) -> dict:
    """Extract text, page counts, and metadata from uploaded document bytes."""
    ext = Path(filename).suffix.lower()
    text = ""
    pages = 1
    ocr_needed = False
    message = "File text extracted successfully."

    if ext == ".pdf":
        text, pages = extract_from_pdf(stream)
        if not text.strip():
            ocr_needed = True
            message = "This PDF appears to be a scanned image without a text layer. OCR may be needed."
    elif ext in (".docx", ".doc"):
        if ext == ".docx":
            text = extract_from_docx(stream)
        else:
            text = extract_from_txt(stream)
    elif ext in (".txt", ".md", ".rtf", ".eml", ".msg", ".log"):
        text = extract_from_txt(stream)
    elif ext in (".png", ".jpg", ".jpeg", ".webp", ".bmp", ".tiff"):
        ocr_needed = True
        message = "Image uploaded. Client-side OCR or AI vision is analyzing visible text."
    else:
        text = extract_from_txt(stream)

    company = detect_company_hint(text) if text else ""

    return {
        "filename": filename,
        "extension": ext,
        "size": len(stream),
        "text": text.strip(),
        "company": company,
        "pages": pages,
        "ocr_needed": ocr_needed,
        "message": message,
    }
