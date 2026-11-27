from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import io
from detector.extract_file import (
    extract_from_txt,
    extract_from_pdf,
    extract_from_docx,
    detect_company_hint,
    extract_file_content,
)
import pypdf
import zipfile


def test_extract_from_txt():
    content = b"Internship at Acme Corp. Stipend Rs 20,000."
    assert "Acme Corp" in extract_from_txt(content)


def test_detect_company_hint():
    text = "Company: Nexora Technologies Pvt Ltd\nOffer Letter for Software Intern"
    comp = detect_company_hint(text)
    assert "Nexora Technologies" in comp


def test_extract_file_content_pdf():
    # Generate in-memory PDF with pypdf
    writer = pypdf.PdfWriter()
    page = writer.add_blank_page(width=300, height=300)
    # Even if blank, it should return pages=1 and not crash
    stream = io.BytesIO()
    writer.write(stream)
    
    res = extract_file_content("offer_letter.pdf", stream.getvalue())
    assert res["extension"] == ".pdf"
    assert res["pages"] == 1
    assert res["ocr_needed"] is True  # because blank page has no text layer


def test_extract_file_content_docx():
    # Generate in-memory minimal docx
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as z:
        doc_xml = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
        <w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
            <w:body>
                <w:p><w:r><w:t>Company: Finvista Solutions</w:t></w:r></w:p>
                <w:p><w:r><w:t>Earn 40000 per month from home.</w:t></w:r></w:p>
            </w:body>
        </w:document>"""
        z.writestr("word/document.xml", doc_xml)
        
    res = extract_file_content("internship.docx", stream.getvalue())
    assert res["extension"] == ".docx"
    assert "Finvista Solutions" in res["text"]
    assert "Finvista Solutions" in res["company"]


def test_flask_upload_endpoint():
    from app import app
    client = app.test_client()
    
    # Test uploading text file
    data = {"file": (io.BytesIO(b"Company: Apex Technologies\nUrgent hiring for data entry."), "test.txt")}
    res = client.post("/api/upload", data=data, content_type="multipart/form-data")
    assert res.status_code == 200
    json_data = res.get_json()
    assert "Apex Technologies" in json_data["company"]
    assert "Urgent hiring" in json_data["text"]

