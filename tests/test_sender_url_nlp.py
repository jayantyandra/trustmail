"""Unit tests for sender, URL, and NLP heuristic analyzers."""

from src.email_parser import parse_eml_bytes, parse_pasted_email
from src.nlp_analyzer import analyze_nlp
from src.sender_analyzer import analyze_sender
from src.url_analyzer import analyze_single_url, analyze_urls


def test_sender_detects_mismatch_homoglyph_and_auth_fail() -> None:
    raw = (
        b"From: Microsoft Security <alert@m1crosoft-verify.example>\r\n"
        b"Reply-To: support@attacker.xyz\r\n"
        b"Subject: Security Alert\r\n"
        b"Authentication-Results: mx.example; spf=fail; dkim=fail; dmarc=fail\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n\r\nBody text."
    )
    result = analyze_sender(parse_eml_bytes(raw))
    assert result.status == "ok"
    assert result.risk_score is not None and result.risk_score >= 60.0
    titles = " ".join(f.title.lower() for f in result.findings)
    assert "reply-to" in titles
    assert "spf" in titles


def test_sender_unavailable_without_headers() -> None:
    result = analyze_sender(parse_pasted_email("Just plain body text with no headers."))
    assert result.status == "unavailable"
    assert result.risk_score is None


def test_url_detects_ip_and_dangerous_scheme() -> None:
    ip_score, ip_findings, _ = analyze_single_url("http://192.0.2.15/login/verify")
    assert ip_score >= 50
    assert any("IP address" in f.title for f in ip_findings)

    js_score, js_findings, _ = analyze_single_url("javascript:alert(1)")
    assert js_score >= 90
    assert any(f.severity == "critical" for f in js_findings)


def test_url_analyzer_handles_empty_urls() -> None:
    res = analyze_urls(parse_pasted_email("No links anywhere in this note."))
    assert res.status == "ok"
    assert res.risk_score == 0.0
    assert res.metadata["url_count"] == 0


def test_nlp_detects_urgency_credentials_and_secrecy() -> None:
    text = (
        "URGENT! Your account will be suspended within 2 hours. "
        "Verify your password and enter your OTP code immediately. "
        "Keep this confidential and do not tell anyone."
    )
    res = analyze_nlp(parse_pasted_email(text))
    assert res.status == "ok"
    assert res.method == "heuristic"
    assert res.risk_score is not None and res.risk_score >= 60.0
    assert res.highlights
