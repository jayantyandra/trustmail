"""Safe static document analyzer for PDF and DOCX email attachments.

Security guarantees:
- NEVER executes documents, embedded scripts, or macros.
- Detects macro-enabled extensions and suspicious internal archive entries
  (e.g., `vbaProject.bin` in Office OpenXML zips) purely via static inspection.
- Extracts text and URLs for downstream phishing/URL review.
"""

from __future__ import annotations

import io
import re
import zipfile

from src.email_parser import extract_urls
from src.models import AttachmentData, EmailData, Finding, ModuleResult

_MACRO_EXTENSIONS = {".docm", ".xlsm", ".pptm", ".dotm", ".xlam", ".vbs", ".js", ".ps1", ".bat", ".exe", ".scr"}
_PDF_EXTENSIONS = {".pdf"}
_DOCX_EXTENSIONS = {".docx"}
_MAX_ZIP_UNCOMPRESSED_BYTES = 50 * 1024 * 1024  # Zip-bomb guard

_DOC_SUSPICIOUS_PATTERNS = [
    (re.compile(r"\b(enable\s+(?:editing|content|macros)|run\s+macro)\b", re.IGNORECASE), "Macro enablement lure", "high", 30.0),
    (re.compile(r"\b(verify\s+your\s+(?:account|password|identity)|reset\s+password)\b", re.IGNORECASE), "Credential request inside attachment", "high", 26.0),
    (re.compile(r"\b(wire\s+transfer|overdue\s+invoice|urgent\s+payment|bank\s+account)\b", re.IGNORECASE), "Payment lure inside attachment", "medium", 18.0),
    (re.compile(r"\b(powershell|cmd\.exe|wscript|mshta|certutil)\b", re.IGNORECASE), "Suspicious command/script keyword", "critical", 40.0),
]


def _ext(filename: str) -> str:
    lower = (filename or "").lower()
    if "." not in lower:
        return ""
    return "." + lower.rsplit(".", 1)[-1]


def _inspect_pdf_bytes(data: bytes) -> tuple[str, list[str], list[Finding], str | None]:
    """Extract text and links from PDF bytes using PyMuPDF if available."""
    findings: list[Finding] = []
    # Static raw-byte indicator check (safe, no execution)
    if b"/JavaScript" in data or b"/JS" in data:
        findings.append(
            Finding(
                category="document",
                severity="high",
                title="PDF contains JavaScript action marker",
                detail="Raw PDF structure contains `/JavaScript` or `/JS` entries. Do not open in untrusted viewers.",
                score_impact=30.0,
                source_module="document_analyzer",
            )
        )
    if b"/OpenAction" in data or b"/Launch" in data:
        findings.append(
            Finding(
                category="document",
                severity="medium",
                title="PDF contains automatic action marker",
                detail="PDF contains `/OpenAction` or `/Launch` directive.",
                score_impact=20.0,
                source_module="document_analyzer",
            )
        )

    try:
        import fitz  # PyMuPDF
    except ImportError:
        return "", [], findings, "PyMuPDF (`fitz`) is not installed; full PDF text extraction is unavailable."

    text_chunks: list[str] = []
    links: list[str] = []
    try:
        with fitz.open(stream=data, filetype="pdf") as doc:
            for page_idx, page in enumerate(doc):
                if page_idx >= 15:  # Cap page processing for safety
                    break
                text_chunks.append(page.get_text("text") or "")
                for link in page.get_links() or []:
                    uri = link.get("uri")
                    if isinstance(uri, str) and uri.strip():
                        links.append(uri.strip())
    except Exception as exc:
        return "", [], findings, f"Could not parse PDF safely: {exc}"

    full_text = "\n".join(text_chunks).strip()
    urls = extract_urls(full_text, extra_urls=links)
    return full_text, urls, findings, None


def _inspect_docx_bytes(data: bytes) -> tuple[str, list[str], list[Finding], str | None]:
    """Extract text, URLs, and macro indicators from DOCX bytes safely."""
    findings: list[Finding] = []
    # Check zip archive safely before passing to python-docx
    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
            total_size = sum(info.file_size for info in zf.infolist())
            if total_size > _MAX_ZIP_UNCOMPRESSED_BYTES:
                return "", [], [
                    Finding(
                        category="document",
                        severity="high",
                        title="DOCX archive exceeds safe expansion limit",
                        detail="Attachment may be malformed or a compressed zip bomb; extraction aborted.",
                        score_impact=30.0,
                        source_module="document_analyzer",
                    )
                ], "DOCX exceeded safe uncompressed size limit."

            names_lower = [n.lower() for n in zf.namelist()]
            if any("vbaproject.bin" in n or "macrosheets" in n for n in names_lower):
                findings.append(
                    Finding(
                        category="document",
                        severity="critical",
                        title="Embedded macro artifact detected in Office file",
                        detail="Static inspection found `vbaProject.bin` or macro entries inside the archive. Never enable macros.",
                        score_impact=45.0,
                        source_module="document_analyzer",
                    )
                )
            if any("oleobject" in n or "embeddings/" in n for n in names_lower):
                findings.append(
                    Finding(
                        category="document",
                        severity="high",
                        title="Embedded OLE/binary object inside DOCX",
                        detail="Document archive contains embedded objects that warrant cautious review.",
                        score_impact=25.0,
                        source_module="document_analyzer",
                    )
                )
    except zipfile.BadZipFile:
        return "", [], findings, "Attachment is not a valid DOCX zip archive."

    try:
        from docx import Document
    except ImportError:
        return "", [], findings, "`python-docx` is not installed; full DOCX text extraction is unavailable."

    try:
        doc = Document(io.BytesIO(data))
        parts: list[str] = [p.text for p in doc.paragraphs if p.text.strip()]
        for table in doc.tables:
            for row in table.rows:
                row_text = " | ".join(cell.text.strip() for cell in row.cells if cell.text.strip())
                if row_text:
                    parts.append(row_text)
        # Extract hyperlink targets from relationships
        rel_urls: list[str] = []
        for rel in doc.part.rels.values():
            if "hyperlink" in rel.reltype and getattr(rel, "target_ref", None):
                rel_urls.append(str(rel.target_ref))
    except Exception as exc:
        return "", [], findings, f"Could not parse DOCX safely: {exc}"

    full_text = "\n".join(parts).strip()
    urls = extract_urls(full_text, extra_urls=rel_urls)
    return full_text, urls, findings, None


def analyze_documents(
    email_data: EmailData,
    extra_attachments: list[AttachmentData] | None = None,
) -> ModuleResult:
    """Statically analyze PDF, DOCX, and risky attachments without executing them."""
    all_attachments = list(email_data.attachments) + list(extra_attachments or [])
    doc_attachments = [
        a for a in all_attachments
        if not a.content_type.startswith("image/")
    ]

    if not doc_attachments:
        return ModuleResult(
            module_name="document_analyzer",
            display_name="Document Analysis",
            status="unavailable",
            method="static_analysis",
            risk_score=None,
            confidence=None,
            label="No Document Attachments",
            summary="No PDF, DOCX, or non-image attachments were found to inspect.",
            metadata={"document_count": 0, "extracted_urls": [], "extracted_texts": {}},
        )

    findings: list[Finding] = []
    extracted_urls: list[str] = []
    extracted_texts: dict[str, str] = {}
    notes: list[str] = []
    score = 0.0

    for att in doc_attachments:
        ext = _ext(att.filename)
        if ext in _MACRO_EXTENSIONS:
            score += 45.0
            findings.append(
                Finding(
                    category="document",
                    severity="critical",
                    title=f"High-risk attachment extension ({ext})",
                    detail=f"Attachment `{att.filename}` uses an executable or macro-enabled file type.",
                    evidence=att.filename,
                    score_impact=45.0,
                    source_module="document_analyzer",
                )
            )

        text = ""
        urls: list[str] = []
        err: str | None = None
        att_findings: list[Finding] = []

        if ext in _PDF_EXTENSIONS or att.content_type == "application/pdf":
            text, urls, att_findings, err = _inspect_pdf_bytes(att.payload)
        elif ext in _DOCX_EXTENSIONS or "wordprocessingml" in att.content_type:
            text, urls, att_findings, err = _inspect_docx_bytes(att.payload)
        elif ext in {".docm", ".xlsm", ".pptm"}:
            _, _, att_findings, err = _inspect_docx_bytes(att.payload)
        else:
            notes.append(f"Static text extraction not supported for `{att.filename}` ({att.content_type}).")

        if err:
            notes.append(f"{att.filename}: {err}")

        findings.extend(att_findings)
        for f in att_findings:
            score += f.score_impact

        if text:
            extracted_texts[att.filename] = text[:4000]
            for pattern, title, sev, pts in _DOC_SUSPICIOUS_PATTERNS:
                m = pattern.search(text)
                if m:
                    score += pts
                    findings.append(
                        Finding(
                            category="document",
                            severity=sev,  # type: ignore[arg-type]
                            title=f"{title} ({att.filename})",
                            detail=f"Matched suspicious content inside `{att.filename}` during static text extraction.",
                            evidence=f'"{m.group(0)}"',
                            score_impact=pts,
                            source_module="document_analyzer",
                        )
                    )

        extracted_urls.extend(urls)

    unique_urls = list(dict.fromkeys(extracted_urls))
    if unique_urls:
        findings.append(
            Finding(
                category="document",
                severity="info",
                title=f"Extracted {len(unique_urls)} URL(s) from document attachment(s)",
                detail="Extracted links are passed to the offline URL analyzer without visiting them.",
                evidence=", ".join(unique_urls[:3]),
                source_module="document_analyzer",
            )
        )

    final_score = min(100.0, score)
    if final_score >= 55:
        label = "High-Risk Attachment Indicators"
    elif final_score >= 25:
        label = "Suspicious Attachment Indicators"
    else:
        label = "No Major Attachment Threats Found"

    summary = f"Statically inspected {len(doc_attachments)} attachment(s) without executing any files or macros."
    if notes:
        summary += " Note: " + " | ".join(notes[:2])

    return ModuleResult(
        module_name="document_analyzer",
        display_name="Document Analysis",
        status="ok",
        method="static_analysis",
        risk_score=round(final_score, 1),
        confidence=0.72,
        label=label,
        summary=summary,
        findings=findings,
        highlights=unique_urls[:5],
        metadata={
            "document_count": len(doc_attachments),
            "extracted_urls": unique_urls,
            "extracted_texts": extracted_texts,
            "notes": notes,
        },
    )
