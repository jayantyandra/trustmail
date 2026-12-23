"""Explainability engine and XSS-safe suspicious content highlighter.

All untrusted email text is strictly HTML-escaped using `html.escape()` before
wrapping matched suspicious spans in `<mark>` tags.
"""

from __future__ import annotations

import html
import re

from src.models import AuthorshipResult, Finding, ModuleResult, RiskAssessment

_SEVERITY_RANK = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}


def collect_explanations(modules: dict[str, ModuleResult]) -> list[Finding]:
    """Aggregate and prioritize security findings across all modules."""
    findings: list[Finding] = []
    for mod in modules.values():
        findings.extend(mod.findings)
    findings.sort(key=lambda f: (_SEVERITY_RANK.get(f.severity, 9), -f.score_impact))
    return findings


def collect_highlights(modules: dict[str, ModuleResult]) -> list[str]:
    """Collect unique suspicious phrases/URLs to highlight inside the email viewer."""
    seen: set[str] = set()
    ordered: list[str] = []
    for mod in modules.values():
        for span in mod.highlights:
            cleaned = (span or "").strip()
            if len(cleaned) < 3:
                continue
            key = cleaned.lower()
            if key not in seen:
                seen.add(key)
                ordered.append(cleaned)
    # Highlight longer phrases first to avoid partial overlapping replacements
    ordered.sort(key=len, reverse=True)
    return ordered[:40]


def highlight_text_safe_html(text: str, spans: list[str]) -> str:
    """Return XSS-safe HTML with matched suspicious spans wrapped in `<mark>` tags."""
    if not text:
        return ""
    escaped = html.escape(text)
    if not spans:
        return escaped.replace("\n", "<br>")

    # Escape spans the same way HTML body was escaped so regex matches safely
    escaped_spans = sorted(
        {html.escape(s) for s in spans if s and len(s.strip()) >= 3},
        key=len,
        reverse=True,
    )
    if not escaped_spans:
        return escaped.replace("\n", "<br>")

    pattern = re.compile("(" + "|".join(re.escape(s) for s in escaped_spans) + ")", re.IGNORECASE)
    highlighted = pattern.sub(r'<mark class="pg-mark">\1</mark>', escaped)
    return highlighted.replace("\n", "<br>")


def generate_recommendations(
    risk: RiskAssessment,
    modules: dict[str, ModuleResult],
    authorship: AuthorshipResult,
) -> list[str]:
    """Produce actionable, context-aware cybersecurity recommendations."""
    recs: list[str] = []
    categories = {f.category for mod in modules.values() for f in mod.findings}

    if risk.risk_level == "High Risk":
        recs.append("Do not click any links, scan QR codes, or open attachments in this email.")
        recs.append("Report this message to your IT/security team or email provider and delete it.")
    elif risk.risk_level == "Suspicious":
        recs.append("Verify the request using a separate trusted channel (official website or known phone number) before replying or clicking.")

    if "credential_request" in categories:
        recs.append("Never enter passwords, OTPs, or MFA codes via links sent in an email; navigate directly to the official portal.")
    if "financial_request" in categories:
        recs.append("Confirm any payment, invoice, or bank-detail change verbally with the known requester.")
    if "sender" in categories or "auth" in categories:
        recs.append("Double-check the actual sender address and Reply-To domain—display names can be easily spoofed.")
    if "url" in categories:
        recs.append("Hover over links or inspect the registrable domain carefully before visiting; avoid shortened or IP-based links.")
    if "document" in categories:
        recs.append("Never enable macros or editing on unexpected Office attachments; inspect PDFs/DOCX only in a safe viewer.")
    if "qr_code" in categories:
        recs.append("Treat embedded QR codes cautiously ('quishing'). TrustMail decoded the payload locally without visiting it.")
    if "secrecy" in categories:
        recs.append("Be wary of requests asking you to keep a transaction secret or bypass normal approval workflows.")

    if authorship.label == "AI-like" and risk.risk_level == "Low Risk":
        recs.append(
            "Note: This email shows AI-like writing style, but low phishing risk. AI-assisted emails can be legitimate."
        )

    if not recs:
        recs.append("No urgent threats detected, but continue verifying unexpected requests or attachments.")

    return recs
