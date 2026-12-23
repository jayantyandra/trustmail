"""Unit tests for static document and vision analyzers."""

import io
import zipfile

from src.document_analyzer import analyze_documents
from src.email_parser import parse_pasted_email
from src.models import AttachmentData
from src.vision_analyzer import analyze_images


def test_document_analyzer_detects_macro_archive_without_execution() -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("word/vbaProject.bin", b"dummy-macro-marker")
    att = AttachmentData(
        filename="invoice.docm",
        content_type="application/vnd.ms-word.document.macroEnabled.12",
        size_bytes=len(buf.getvalue()),
        payload=buf.getvalue(),
    )
    res = analyze_documents(parse_pasted_email("See attached invoice."), extra_attachments=[att])
    assert res.status == "ok"
    assert res.risk_score is not None and res.risk_score >= 60.0
    titles = " ".join(f.title.lower() for f in res.findings)
    assert "macro" in titles


def test_document_and_vision_unavailable_when_no_attachments() -> None:
    email = parse_pasted_email("Plain email without attachments.")
    assert analyze_documents(email).status == "unavailable"
    assert analyze_images(email).status == "unavailable"
