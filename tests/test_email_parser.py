"""Unit tests for safe email parsing and URL extraction."""

from src.email_parser import extract_urls, parse_eml_bytes, parse_pasted_email


def test_parse_eml_extracts_headers_and_defanged_urls() -> None:
    raw = (
        b"From: Alice <alice@sender.example>\r\n"
        b"Reply-To: bob@other.example\r\n"
        b"Subject: Test Notice\r\n"
        b"Authentication-Results: mx.example; spf=fail; dkim=pass\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
        b"Visit hxxps://login.fake.example/reset or https://example.org/help.\r\n"
    )
    data = parse_eml_bytes(raw)
    assert data.source_type == "eml"
    assert data.sender_email == "alice@sender.example"
    assert data.sender_domain == "sender.example"
    assert data.reply_to_domain == "other.example"
    assert data.subject == "Test Notice"
    assert len(data.urls) == 2
    assert "hxxps://login.fake.example/reset" in data.urls
    assert "https://example.org/help" in data.urls


def test_parse_pasted_plain_text_with_overrides() -> None:
    data = parse_pasted_email(
        "Please check https://portal.example.com/status.",
        sender_override="IT Desk <it@corp.example>",
        subject_override="Status Update",
    )
    assert data.source_type == "pasted"
    assert data.sender_email == "it@corp.example"
    assert data.subject == "Status Update"
    assert data.urls == ["https://portal.example.com/status"]


def test_parse_html_strips_script_tags_and_keeps_links() -> None:
    raw = (
        b"From: test@example.com\r\n"
        b"Subject: HTML Email\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n\r\n"
        b"<html><body><script>alert(1)</script><p>Hello <a href='https://safe.example/doc'>here</a></p></body></html>"
    )
    data = parse_eml_bytes(raw)
    assert "alert(1)" not in data.body_text
    assert "Hello" in data.body_text
    assert "https://safe.example/doc" in data.urls


def test_extract_urls_deduplicates_and_strips_punctuation() -> None:
    text = "See (https://example.com/a), https://example.com/a! and www.example.org."
    urls = extract_urls(text)
    assert urls == ["https://example.com/a", "www.example.org"]
