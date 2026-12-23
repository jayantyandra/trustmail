"""Shared data models for TrustMail."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

AnalysisStatus = Literal["ok", "uncertain", "unavailable", "error"]
AnalysisMethod = Literal["trained_ml", "heuristic", "hybrid", "parser", "static_analysis"]
RiskLevel = Literal["Low Risk", "Suspicious", "High Risk"]
AuthorshipLabel = Literal["Human-like", "AI-like", "Uncertain"]


@dataclass
class AttachmentData:
    """Represents an extracted email attachment kept safely in memory."""

    filename: str
    content_type: str
    size_bytes: int
    payload: bytes = field(repr=False)
    is_inline: bool = False


@dataclass
class EmailData:
    """Normalized representation of a pasted email or uploaded .eml file."""

    source_type: Literal["pasted", "eml"]
    raw_text: str = ""
    subject: str = ""
    sender_raw: str = ""
    sender_name: str = ""
    sender_email: str = ""
    sender_domain: str = ""
    reply_to_raw: str = ""
    reply_to_email: str = ""
    reply_to_domain: str = ""
    recipients: list[str] = field(default_factory=list)
    date: str = ""
    headers: dict[str, list[str]] = field(default_factory=dict)
    body_text: str = ""
    body_html: str = ""
    urls: list[str] = field(default_factory=list)
    attachments: list[AttachmentData] = field(default_factory=list)
    parse_warnings: list[str] = field(default_factory=list)

    @property
    def combined_text(self) -> str:
        """Return subject + body text for NLP/ML analysis."""
        parts = [part.strip() for part in (self.subject, self.body_text) if part and part.strip()]
        return "\n\n".join(parts)


@dataclass
class Finding:
    """A single explainable security or authorship finding."""

    category: str
    severity: Literal["info", "low", "medium", "high", "critical"]
    title: str
    detail: str
    evidence: str = ""
    score_impact: float = 0.0
    source_module: str = ""


@dataclass
class ModuleResult:
    """Standardized output contract returned by every detection module."""

    module_name: str
    display_name: str
    status: AnalysisStatus
    method: AnalysisMethod
    risk_score: float | None = None  # 0-100 for phishing modules; None if unavailable/non-risk
    confidence: float | None = None  # 0-1 when meaningful
    label: str = ""
    summary: str = ""
    findings: list[Finding] = field(default_factory=list)
    highlights: list[str] = field(default_factory=list)  # Exact phrases/URLs to highlight in UI
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class AuthorshipResult:
    """Independent AI authorship estimate (never mixed into phishing risk)."""

    status: AnalysisStatus
    method: AnalysisMethod
    label: AuthorshipLabel
    ai_likelihood_score: float | None  # 0-100 heuristic score, None if insufficient text
    summary: str
    signals: list[Finding] = field(default_factory=list)
    metrics: dict[str, float] = field(default_factory=dict)
    caveat: str = (
        "AI authorship estimation is independent of phishing risk. "
        "An AI-written email can be completely legitimate, and a human-written email can be phishing."
    )


@dataclass
class RiskAssessment:
    """Aggregated phishing risk assessment (excludes AI authorship)."""

    risk_score: float  # 0-100
    risk_level: RiskLevel
    summary: str
    active_modules: list[str] = field(default_factory=list)
    unavailable_modules: list[str] = field(default_factory=list)
    module_contributions: dict[str, float] = field(default_factory=dict)


@dataclass
class AnalysisReport:
    """Complete multimodal analysis report rendered by the UI."""

    email: EmailData
    risk: RiskAssessment
    authorship: AuthorshipResult
    modules: dict[str, ModuleResult] = field(default_factory=dict)
    explanations: list[Finding] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)
    highlighted_spans: list[str] = field(default_factory=list)
    analyzed_at_utc: str = ""
