"""Read-only Google OAuth 2.0 & Gmail API integration for TrustMail.

Security guarantees:
- Requests ONLY `https://www.googleapis.com/auth/gmail.readonly`.
- Never requests send, modify, compose, or delete scopes.
- Never hardcodes secrets or tokens; reads configuration from environment variables.
- Never logs email contents, tokens, or client secrets.
"""

from __future__ import annotations

import base64
import os
from email.utils import getaddresses, parseaddr
from pathlib import Path
from typing import Any

from src.email_parser import extract_urls, html_to_text_and_links
from src.integrations import MailAuthError, MailFetchError, MailMessageSummary
from src.models import EmailData

# Strictly read-only Gmail scope
GMAIL_SCOPES: tuple[str, ...] = ("https://www.googleapis.com/auth/gmail.readonly",)
DEFAULT_MAX_RESULTS = 15


def _extract_domain(addr: str) -> str:
    if "@" not in addr:
        return ""
    return addr.rsplit("@", 1)[-1].strip().lower().strip(">.")


def get_gmail_config_status() -> tuple[bool, str]:
    """Check whether Gmail OAuth client configuration is available in env."""
    secrets_file = os.getenv("GMAIL_CLIENT_SECRETS_FILE", "").strip()
    if secrets_file:
        if Path(secrets_file).exists():
            return True, f"Configured via credentials file ({Path(secrets_file).name})."
        return False, f"GMAIL_CLIENT_SECRETS_FILE not found: {secrets_file}"

    client_id = os.getenv("GMAIL_CLIENT_ID", "").strip()
    client_secret = os.getenv("GMAIL_CLIENT_SECRET", "").strip()
    if client_id and client_secret:
        return True, "Configured via GMAIL_CLIENT_ID / GMAIL_CLIENT_SECRET environment variables."

    return (
        False,
        "Gmail OAuth is not configured. Set GMAIL_CLIENT_SECRETS_FILE or "
        "GMAIL_CLIENT_ID + GMAIL_CLIENT_SECRET in your .env file (see .env.example).",
    )


def _build_client_config() -> dict[str, Any]:
    client_id = os.getenv("GMAIL_CLIENT_ID", "").strip()
    client_secret = os.getenv("GMAIL_CLIENT_SECRET", "").strip()
    redirect_uri = os.getenv("GMAIL_REDIRECT_URI", "http://localhost").strip() or "http://localhost"
    if not client_id or not client_secret:
        raise MailAuthError(
            "Missing GMAIL_CLIENT_ID or GMAIL_CLIENT_SECRET in environment variables."
        )
    return {
        "installed": {
            "client_id": client_id,
            "client_secret": client_secret,
            "auth_uri": "https://accounts.google.com/o/oauth2/auth",
            "token_uri": "https://oauth2.googleapis.com/token",
            "redirect_uris": [redirect_uri],
        }
    }


def authenticate_gmail() -> Any:
    """Run local read-only Google OAuth 2.0 flow and return in-memory credentials."""
    configured, message = get_gmail_config_status()
    if not configured:
        raise MailAuthError(message)

    try:
        from google_auth_oauthlib.flow import InstalledAppFlow
    except ImportError as exc:
        raise MailAuthError(
            "Missing dependency `google-auth-oauthlib`. Install requirements.txt to enable Gmail integration."
        ) from exc

    secrets_file = os.getenv("GMAIL_CLIENT_SECRETS_FILE", "").strip()
    try:
        if secrets_file:
            flow = InstalledAppFlow.from_client_secrets_file(secrets_file, scopes=list(GMAIL_SCOPES))
        else:
            flow = InstalledAppFlow.from_client_config(_build_client_config(), scopes=list(GMAIL_SCOPES))

        # Local loopback server opens user's browser for consent.
        # Tokens are returned in memory only and NOT persisted to disk by default.
        creds = flow.run_local_server(port=0, prompt="consent", open_browser=True)
        return creds
    except MailAuthError:
        raise
    except Exception as exc:
        raise MailAuthError(f"Gmail authentication failed ({exc.__class__.__name__}).") from exc


def _build_gmail_service(credentials: Any) -> Any:
    try:
        from googleapiclient.discovery import build
    except ImportError as exc:
        raise MailFetchError(
            "Missing dependency `google-api-python-client`. Install requirements.txt to enable Gmail integration."
        ) from exc
    return build("gmail", "v1", credentials=credentials, cache_discovery=False)


def _decode_base64url(data: str) -> str:
    if not data:
        return ""
    padded = data + "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8", errors="replace")


def _extract_gmail_bodies(payload: dict[str, Any]) -> tuple[str, str]:
    """Recursively collect text/plain and text/html parts from a Gmail payload."""
    plain_parts: list[str] = []
    html_parts: list[str] = []

    def _walk(part: dict[str, Any]) -> None:
        mime_type = (part.get("mimeType") or "").lower()
        body = part.get("body") or {}
        data = body.get("data") or ""

        if mime_type == "text/plain" and data:
            plain_parts.append(_decode_base64url(data))
        elif mime_type == "text/html" and data:
            html_parts.append(_decode_base64url(data))

        for sub in part.get("parts") or []:
            _walk(sub)

    _walk(payload)
    body_text = "\n\n".join(p.strip() for p in plain_parts if p and p.strip())
    body_html = "\n\n".join(h.strip() for h in html_parts if h and h.strip())
    return body_text, body_html


def parse_gmail_message_payload(message: dict[str, Any]) -> EmailData:
    """Convert a Gmail API `users.messages.get(format='full')` dict into EmailData."""
    payload = message.get("payload") or {}
    raw_headers = payload.get("headers") or []

    headers: dict[str, list[str]] = {}
    for entry in raw_headers:
        name = str(entry.get("name", "")).strip()
        value = str(entry.get("value", ""))
        if name:
            headers.setdefault(name.lower(), []).append(value)

    sender_raw = (headers.get("from") or [""])[0]
    sender_name, sender_email = parseaddr(sender_raw)
    sender_email = sender_email.strip().lower()

    reply_to_raw = (headers.get("reply-to") or [""])[0]
    _, reply_to_email = parseaddr(reply_to_raw)
    reply_to_email = reply_to_email.strip().lower()

    recipients = [
        addr.strip().lower()
        for _, addr in getaddresses(headers.get("to", []) + headers.get("cc", []))
        if addr
    ]

    subject = (headers.get("subject") or [""])[0].strip()
    date = (headers.get("date") or [""])[0].strip()

    body_text, body_html = _extract_gmail_bodies(payload)
    html_links: list[str] = []
    if body_html:
        html_text, html_links = html_to_text_and_links(body_html)
        if not body_text:
            body_text = html_text

    warnings: list[str] = []
    if not body_text and not body_html:
        snippet = str(message.get("snippet", "") or "").strip()
        if snippet:
            body_text = snippet
            warnings.append("Full body was empty; Gmail message snippet was used.")
        else:
            warnings.append("Email appears to have an empty body.")

    urls = extract_urls(body_text + "\n" + body_html, extra_urls=html_links)

    return EmailData(
        source_type="eml",
        raw_text="",
        subject=subject,
        sender_raw=sender_raw,
        sender_name=sender_name.strip(),
        sender_email=sender_email,
        sender_domain=_extract_domain(sender_email),
        reply_to_raw=reply_to_raw,
        reply_to_email=reply_to_email,
        reply_to_domain=_extract_domain(reply_to_email),
        recipients=recipients,
        date=date,
        headers=headers,
        body_text=body_text,
        body_html=body_html,
        urls=urls,
        attachments=[],
        parse_warnings=warnings,
    )


def list_recent_gmail_messages(
    credentials: Any,
    max_results: int = DEFAULT_MAX_RESULTS,
    service: Any | None = None,
) -> list[MailMessageSummary]:
    """List recent Gmail messages using metadata-only fetches."""
    if not credentials and service is None:
        raise MailAuthError("Not connected to Gmail.")

    try:
        gmail = service or _build_gmail_service(credentials)
        resp = (
            gmail.users()
            .messages()
            .list(userId="me", maxResults=max(1, min(50, max_results)), labelIds=["INBOX"])
            .execute()
        )
        items = resp.get("messages") or []
        summaries: list[MailMessageSummary] = []

        for item in items:
            msg_id = str(item.get("id", "")).strip()
            if not msg_id:
                continue
            meta = (
                gmail.users()
                .messages()
                .get(
                    userId="me",
                    id=msg_id,
                    format="metadata",
                    metadataHeaders=["From", "Subject", "Date"],
                )
                .execute()
            )
            meta_headers = {
                str(h.get("name", "")).lower(): str(h.get("value", ""))
                for h in (meta.get("payload") or {}).get("headers") or []
            }
            summaries.append(
                MailMessageSummary(
                    message_id=msg_id,
                    provider="gmail",
                    subject=meta_headers.get("subject", "(No Subject)").strip() or "(No Subject)",
                    sender=meta_headers.get("from", "Unknown Sender").strip(),
                    date=meta_headers.get("date", "").strip(),
                    snippet=str(meta.get("snippet", "") or "").strip(),
                )
            )
        return summaries
    except MailAuthError:
        raise
    except Exception as exc:
        raise MailFetchError(f"Failed to list Gmail messages ({exc.__class__.__name__}).") from exc


def fetch_gmail_email(
    credentials: Any,
    message_id: str,
    service: Any | None = None,
) -> EmailData:
    """Fetch a single Gmail message and normalize it into EmailData."""
    if not credentials and service is None:
        raise MailAuthError("Not connected to Gmail.")
    if not message_id or not message_id.strip():
        raise MailFetchError("A valid Gmail message ID is required.")

    try:
        gmail = service or _build_gmail_service(credentials)
        message = gmail.users().messages().get(userId="me", id=message_id.strip(), format="full").execute()
        return parse_gmail_message_payload(message)
    except (MailAuthError, MailFetchError):
        raise
    except Exception as exc:
        raise MailFetchError(f"Failed to fetch Gmail message ({exc.__class__.__name__}).") from exc
