"""Unit tests for Gmail and Outlook read-only integrations (mocked, no live OAuth)."""

from __future__ import annotations

import base64

import pytest

from src.integrations import MailAuthError, MailFetchError
from src.integrations.gmail_client import (
    GMAIL_SCOPES,
    authenticate_gmail,
    fetch_gmail_email,
    get_gmail_config_status,
    list_recent_gmail_messages,
    parse_gmail_message_payload,
)
from src.integrations.outlook_client import (
    OUTLOOK_SCOPES,
    authenticate_outlook,
    fetch_outlook_email,
    get_outlook_config_status,
    list_recent_outlook_messages,
    parse_outlook_message_payload,
)
from src.pipeline import run_analysis


def _b64url(text: str) -> str:
    return base64.urlsafe_b64encode(text.encode("utf-8")).decode("ascii").rstrip("=")


def test_scopes_are_strictly_read_only() -> None:
    assert GMAIL_SCOPES == ("https://www.googleapis.com/auth/gmail.readonly",)
    assert OUTLOOK_SCOPES == ("Mail.Read",)
    assert all("send" not in s.lower() and "delete" not in s.lower() for s in GMAIL_SCOPES + OUTLOOK_SCOPES)


def test_gmail_parse_payload_and_run_analysis() -> None:
    sample_gmail = {
        "id": "msg-123",
        "snippet": "Urgent password reset",
        "payload": {
            "headers": [
                {"name": "From", "value": "Security Desk <alert@m1crosoft-verify.example>"},
                {"name": "Reply-To", "value": "help@attacker.xyz"},
                {"name": "Subject", "value": "Urgent: Verify your account within 2 hours"},
                {"name": "Date", "value": "Tue, 22 Dec 2026 10:00:00 +0000"},
                {"name": "Authentication-Results", "value": "mx.example; spf=fail; dmarc=fail"},
            ],
            "mimeType": "multipart/alternative",
            "parts": [
                {
                    "mimeType": "text/plain",
                    "body": {
                        "data": _b64url(
                            "Your account will be suspended immediately. "
                            "Verify your password at hxxps://login.fake.example/reset."
                        )
                    },
                }
            ],
        },
    }

    email_data = parse_gmail_message_payload(sample_gmail)
    assert email_data.sender_email == "alert@m1crosoft-verify.example"
    assert email_data.reply_to_domain == "attacker.xyz"
    assert email_data.subject == "Urgent: Verify your account within 2 hours"
    assert "authentication-results" in email_data.headers
    assert "hxxps://login.fake.example/reset" in email_data.urls

    report = run_analysis(email_data)
    assert report.risk.risk_level in {"Suspicious", "High Risk"}


def test_outlook_parse_payload_html_and_headers() -> None:
    sample_outlook = {
        "id": "out-456",
        "subject": "Weekly Project Sync",
        "receivedDateTime": "2026-12-22T09:00:00Z",
        "from": {"emailAddress": {"name": "Alex Rivera", "address": "alex@acme-corp.example"}},
        "replyTo": [{"emailAddress": {"name": "Alex", "address": "alex@acme-corp.example"}}],
        "toRecipients": [{"emailAddress": {"name": "Team", "address": "team@acme-corp.example"}}],
        "body": {
            "contentType": "html",
            "content": "<html><body><script>evil()</script><p>Notes at <a href='https://acme-corp.example/notes'>here</a></p></body></html>",
        },
        "internetMessageHeaders": [
            {"name": "Authentication-Results", "value": "spf=pass; dkim=pass; dmarc=pass"},
        ],
    }

    email_data = parse_outlook_message_payload(sample_outlook)
    assert email_data.sender_email == "alex@acme-corp.example"
    assert "evil()" not in email_data.body_text
    assert "https://acme-corp.example/notes" in email_data.urls
    assert "authentication-results" in email_data.headers

    report = run_analysis(email_data)
    assert report.risk.risk_level == "Low Risk"


def test_gmail_mocked_list_and_fetch() -> None:
    class _Exec:
        def __init__(self, data):
            self._data = data

        def execute(self):
            return self._data

    class _Messages:
        def list(self, **kwargs):
            return _Exec({"messages": [{"id": "m1"}]})

        def get(self, **kwargs):
            if kwargs.get("format") == "metadata":
                return _Exec(
                    {
                        "id": "m1",
                        "snippet": "Hello",
                        "payload": {
                            "headers": [
                                {"name": "Subject", "value": "Hello Team"},
                                {"name": "From", "value": "bob@example.com"},
                                {"name": "Date", "value": "Mon, 21 Dec 2026 08:00:00 +0000"},
                            ]
                        },
                    }
                )
            return _Exec(
                {
                    "id": "m1",
                    "payload": {
                        "headers": [
                            {"name": "Subject", "value": "Hello Team"},
                            {"name": "From", "value": "bob@example.com"},
                        ],
                        "mimeType": "text/plain",
                        "body": {"data": _b64url("Just checking in on tomorrow's meeting.")},
                    },
                }
            )

    class _Users:
        def messages(self):
            return _Messages()

    class _FakeService:
        def users(self):
            return _Users()

    summaries = list_recent_gmail_messages(credentials="fake", service=_FakeService())
    assert len(summaries) == 1
    assert summaries[0].provider == "gmail"
    assert summaries[0].subject == "Hello Team"

    email_data = fetch_gmail_email(credentials="fake", message_id="m1", service=_FakeService())
    assert email_data.body_text == "Just checking in on tomorrow's meeting."


def test_outlook_mocked_list_and_fetch() -> None:
    def _fake_getter(token, path, params=None):
        if path.endswith("/Inbox/messages"):
            return {
                "value": [
                    {
                        "id": "om1",
                        "subject": "Quarterly Report",
                        "from": {"emailAddress": {"name": "Finance", "address": "fin@example.com"}},
                        "receivedDateTime": "2026-12-21T12:00:00Z",
                        "bodyPreview": "Attached is the report.",
                    }
                ]
            }
        return {
            "id": "om1",
            "subject": "Quarterly Report",
            "from": {"emailAddress": {"name": "Finance", "address": "fin@example.com"}},
            "receivedDateTime": "2026-12-21T12:00:00Z",
            "body": {"contentType": "text", "content": "Please review the quarterly report."},
            "internetMessageHeaders": [],
        }

    summaries = list_recent_outlook_messages("fake-token", getter=_fake_getter)
    assert len(summaries) == 1
    assert summaries[0].provider == "outlook"
    assert summaries[0].subject == "Quarterly Report"

    email_data = fetch_outlook_email("fake-token", "om1", getter=_fake_getter)
    assert email_data.body_text == "Please review the quarterly report."


def test_missing_oauth_config_raises_clean_auth_error(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in ("GMAIL_CLIENT_SECRETS_FILE", "GMAIL_CLIENT_ID", "GMAIL_CLIENT_SECRET", "OUTLOOK_CLIENT_ID"):
        monkeypatch.delenv(var, raising=False)

    g_ok, _ = get_gmail_config_status()
    o_ok, _ = get_outlook_config_status()
    assert g_ok is False
    assert o_ok is False

    with pytest.raises(MailAuthError):
        authenticate_gmail()
    with pytest.raises(MailAuthError):
        authenticate_outlook()
    with pytest.raises(MailAuthError):
        list_recent_gmail_messages(credentials=None)
    with pytest.raises(MailFetchError):
        fetch_outlook_email("tok", "")
