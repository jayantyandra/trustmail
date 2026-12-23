"""Unit tests for risk scoring independence and XSS-safe explainability."""

from src.ai_authorship import estimate_ai_authorship
from src.explainability import highlight_text_safe_html
from src.models import ModuleResult
from src.risk_engine import compute_risk_assessment
from src.pipeline import analyze_eml
from pathlib import Path


def test_highlight_escapes_html_to_prevent_xss() -> None:
    rendered = highlight_text_safe_html(
        "<script>alert('xss')</script> Please verify your password now.",
        ["verify your password"],
    )
    assert "<script>" not in rendered
    assert "&lt;script&gt;" in rendered
    assert '<mark class="pg-mark">verify your password</mark>' in rendered


def test_risk_engine_excludes_unavailable_modules() -> None:
    modules = {
        "ml_classifier": ModuleResult("ml_classifier", "ML", "unavailable", "trained_ml", None),
        "nlp_analyzer": ModuleResult("nlp_analyzer", "NLP", "ok", "heuristic", 80.0),
        "sender_analyzer": ModuleResult("sender_analyzer", "Sender", "ok", "heuristic", 70.0),
    }
    risk = compute_risk_assessment(modules)
    assert risk.risk_level == "High Risk"
    assert "ML" in risk.unavailable_modules
    assert "NLP" in risk.active_modules


def test_ai_style_legit_sample_remains_low_risk() -> None:
    sample_path = Path("samples/ai_style_legit_newsletter.eml")
    report = analyze_eml(sample_path.read_bytes())
    assert report.authorship.label == "AI-like"
    assert report.risk.risk_level == "Low Risk"
