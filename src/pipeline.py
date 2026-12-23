"""End-to-end multimodal TrustMail analysis pipeline."""

from __future__ import annotations

from datetime import datetime, timezone

from src.ai_authorship import estimate_ai_authorship
from src.document_analyzer import analyze_documents
from src.email_parser import parse_eml_bytes, parse_pasted_email
from src.explainability import collect_explanations, collect_highlights, generate_recommendations
from src.ml_classifier import classify_email_ml
from src.models import AnalysisReport, AttachmentData, EmailData
from src.nlp_analyzer import analyze_nlp
from src.risk_engine import compute_risk_assessment
from src.sender_analyzer import analyze_sender
from src.url_analyzer import analyze_urls
from src.vision_analyzer import analyze_images


def run_analysis(
    email_data: EmailData,
    extra_attachments: list[AttachmentData] | None = None,
) -> AnalysisReport:
    """Execute all detection modules safely and produce an explainable AnalysisReport."""
    doc_result = analyze_documents(email_data, extra_attachments=extra_attachments)
    vision_result = analyze_images(email_data, extra_images=extra_attachments)

    # Combine URLs found in documents and QR/OCR images for offline URL risk inspection
    extra_urls = list(doc_result.metadata.get("extracted_urls", [])) + list(
        vision_result.metadata.get("extracted_urls", [])
    )

    ml_result = classify_email_ml(email_data)
    nlp_result = analyze_nlp(email_data)
    sender_result = analyze_sender(email_data)
    url_result = analyze_urls(email_data, extra_urls=extra_urls)

    # Independent AI authorship module (NOT passed to risk_engine!)
    authorship = estimate_ai_authorship(email_data)

    modules = {
        "ml_classifier": ml_result,
        "nlp_analyzer": nlp_result,
        "sender_analyzer": sender_result,
        "url_analyzer": url_result,
        "document_analyzer": doc_result,
        "vision_analyzer": vision_result,
    }

    risk = compute_risk_assessment(modules)
    explanations = collect_explanations(modules)
    highlights = collect_highlights(modules)
    recommendations = generate_recommendations(risk, modules, authorship)

    return AnalysisReport(
        email=email_data,
        risk=risk,
        authorship=authorship,
        modules=modules,
        explanations=explanations,
        recommendations=recommendations,
        highlighted_spans=highlights,
        analyzed_at_utc=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
    )


def analyze_eml(raw_bytes: bytes, extra_attachments: list[AttachmentData] | None = None) -> AnalysisReport:
    """Convenience helper to parse and analyze raw .eml bytes."""
    email_data = parse_eml_bytes(raw_bytes)
    return run_analysis(email_data, extra_attachments=extra_attachments)


def analyze_pasted(
    raw_text: str,
    sender_override: str = "",
    reply_to_override: str = "",
    subject_override: str = "",
    extra_attachments: list[AttachmentData] | None = None,
) -> AnalysisReport:
    """Convenience helper to parse and analyze copy-pasted email content."""
    email_data = parse_pasted_email(
        raw_text=raw_text,
        sender_override=sender_override,
        reply_to_override=reply_to_override,
        subject_override=subject_override,
    )
    return run_analysis(email_data, extra_attachments=extra_attachments)
