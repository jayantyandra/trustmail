"""End-to-end pipeline smoke tests using safe demo samples."""

from pathlib import Path

from src.pipeline import analyze_eml, analyze_pasted


def test_end_to_end_legit_sample() -> None:
    report = analyze_eml(Path("samples/legit_team_update.eml").read_bytes())
    assert report.risk.risk_level == "Low Risk"
    assert report.recommendations


def test_end_to_end_human_phish_sample() -> None:
    report = analyze_eml(Path("samples/human_phish_urgent.eml").read_bytes())
    assert report.risk.risk_level == "High Risk"
    assert len(report.explanations) >= 4
    assert report.highlighted_spans


def test_end_to_end_ai_style_phish_sample() -> None:
    report = analyze_eml(Path("samples/ai_style_phish_sample.eml").read_bytes())
    assert report.risk.risk_level in {"Suspicious", "High Risk"}
    assert report.authorship.label == "AI-like"


def test_end_to_end_pasted_bec_sample() -> None:
    text = Path("samples/pasted_suspicious_sample.txt").read_text(encoding="utf-8")
    report = analyze_pasted(text)
    assert report.risk.risk_level in {"Suspicious", "High Risk"}
    assert any("gift" in h.lower() or "confidential" in h.lower() for h in report.highlighted_spans)
