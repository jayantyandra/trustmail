"""Read-only Microsoft OAuth 2.0 & Graph API integration for TrustMail.

Security guarantees:
- Requests ONLY `Mail.Read` delegated permission.
- Never requests `Mail.Send`, `Mail.ReadWrite`, or delete permissions.
- Never hardcodes client IDs, client secrets, or access tokens.
- Keeps access tokens in memory (`st.session_state`) and never logs them.
"""

from __future__ import annotations

import os
from typing import Any
from urllib.parse import quote

from src.email_parser import extract_urls, html_to_text_and_links
from src.integrations import MailAuthError, MailFetchError, MailMessageSummary
from src.models import EmailData

# Strictly read-only Microsoft Graph delegated scope
OUTLOOK_SCOPES: tuple[str, ...] = ("Mail.Read",)
GRAPH_BASE_URL = "https://graph.microsoft.com/v1.0"
DEFAULT_AUTHORITY = "https://login.microsoftonline.com/common"
DEFAULT_MAX_RESULTS = 15
REQUEST_TIMEOUT_SECONDS = 15


def _extract_domain(addr: str) -> str:
    if "@" not in addr:
        return ""
    return addr.rsplit("@", 1)[-1].strip().lower().strip(">.")


def get_outlook_config_status() -> tuple[bool, str]:
    """Check whether Microsoft Entra OAuth client configuration is available in env."""
    client_id = os.getenv("OUTLOOK_CLIENT_ID", "").strip()
    if client_id:
        return True, "Configured via OUTLOOK_CLIENT_ID environment variable."
    return (
        False,
        "Outlook OAuth is not configured. Set OUTLOOK_CLIENT_ID (and optionally OUTLOOK_TENANT_ID) "
        "in your .env file (see .env.example).",
    )


def authenticate_outlook() -> dict[str, Any]:
    """Run MSAL interactive OAuth 2.0 flow with read-only Mail.Read scope.

    Returns an in-memory dict containing `access_token` and optional `account_username`.
    """
    configured, message = get_outlook_config_status()
    if not configured:
        raise MailAuthError(message)

    try:
        import msal
    except ImportError as exc:
        raise MailAuthError(
            "Missing dependency `msal`. Install requirements.txt to enable Outlook integration."
        ) from exc

    client_id = os.getenv("OUTLOOK_CLIENT_ID", "").strip()
    tenant_id = os.getenv("OUTLOOK_TENANT_ID", "common").strip() or "common"
    authority = f"https://login.microsoftonline.com/{tenant_id}"

    try:
        app = msal.PublicClientApplication(client_id=client_id, authority=authority)
        result = app.acquire_token_interactive(scopes=list(OUTLOOK_SCOPES))
    except Exception as exc:
        raise MailAuthError(f"Outlook authentication failed ({exc.__class__.__name__}).") from exc

    if not result or "access_token" not in result:
        error_desc = (result or {}).get("error_description") or (result or {}).get("error") or "Unknown error"
        # Do not include raw token payloads in errors
        raise MailAuthError(f"Outlook authentication did not return a token: {str(error_desc)[:180]}")

    claims = result.get("id_token_claims") or {}
    return {
        "access_token": result["access_token"],
        "account_username": str(claims.get("preferred_username", "") or ""),
    }


def _graph_get(access_token: str, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    if not access_token or not access_token.strip():
        raise MailAuthError("Not connected to Outlook.")

    try:
        import requests
    except ImportError as exc:
        raise MailFetchError(
            "Missing dependency `requests`. Install requirements.txt to enable Outlook integration."
        ) from exc

    headers = {
        "Authorization": f"Bearer {access_token}",
        "Accept": "application/json",
    }
    try:
        resp = requests.get(
            f"{GRAPH_BASE_URL}{path}",
            headers=headers,
            params=params,
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
    except Exception as exc:
        raise MailFetchError(f"Network error contacting Microsoft Graph ({exc.__class__.__name__}).") from exc

    if resp.status_code in {401, 403}:
        raise MailAuthError(f"Outlook access denied or token expired (HTTP {resp.status_code}).")
    if resp.status_code >= 400:
        raise MailFetchError(f"Microsoft Graph API error (HTTP {resp.status_code}).")

    try:
        return resp.json()
    except Exception as exc:
        raise MailFetchError("Invalid JSON response from Microsoft Graph.") from exc


def _format_graph_address(addr_obj: dict[str, Any] | None) -> tuple[str, str, str]:
    """Return (raw, display_name, email_lower) from a Graph emailAddress wrapper."""
    email_info = (addr_obj or {}).get("emailAddress") or {}
    name = str(email_info.get("name", "") or "").strip()
    address = str(email_info.get("address", "") or "").strip().lower()
    if name and address:
        raw = f"{name} <{address}>"
    else:
        raw = address or name
    return raw, name, address


def parse_outlook_message_payload(message: dict[str, Any]) -> EmailData:
    """Convert a Microsoft Graph message JSON dict into normalized EmailData."""
    sender_raw, sender_name, sender_email = _format_graph_address(message.get("from"))

    reply_to_list = message.get("replyTo") or []
    reply_to_raw, _, reply_to_email = _format_graph_address(reply_to_list[0] if reply_to_list else None)

    recipients: list[str] = []
    for key in ("toRecipients", "ccRecipients"):
        for entry in message.get(key) or []:
            _, _, addr = _format_graph_address(entry)
            if addr:
                recipients.append(addr)

    headers: dict[str, list[str]] = {}
    for h in message.get("internetMessageHeaders") or []:
        name = str(h.get("name", "")).strip()
        value = str(h.get("value", ""))
        if name:
            headers.setdefault(name.lower(), []).append(value)

    subject = str(message.get("subject", "") or "").strip()
    date = str(message.get("receivedDateTime", "") or "").strip()

    body_obj = message.get("body") or {}
    content_type = str(body_obj.get("contentType", "") or "").lower()
    content = str(body_obj.get("content", "") or "")

    body_text = ""
    body_html = ""
    html_links: list[str] = []
    if content_type == "html":
        body_html = content
        body_text, html_links = html_to_text_and_links(body_html)
    else:
        body_text = content.strip()

    warnings: list[str] = []
    if not body_text and not body_html:
        preview = str(message.get("bodyPreview", "") or "").strip()
        if preview:
            body_text = preview
            warnings.append("Full body was empty; Outlook body preview was used.")
        else:
            warnings.append("Email appears to have an empty body.")

    urls = extract_urls(body_text + "\n" + body_html, extra_urls=html_links)

    return EmailData(
        source_type="eml",
        raw_text="",
        subject=subject,
        sender_raw=sender_raw,
        sender_name=sender_name,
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


def list_recent_outlook_messages(
    access_token: str,
    max_results: int = DEFAULT_MAX_RESULTS,
    getter: Any | None = None,
) -> list[MailMessageSummary]:
    """List recent Outlook inbox messages via Microsoft Graph."""
    fetch = getter or _graph_get
    params = {
        "$top": max(1, min(50, max_results)),
        "$select": "id,subject,from,receivedDateTime,bodyPreview",
        "$orderby": "receivedDateTime desc",
    }
    data = fetch(access_token, "/me/mailFolders/Inbox/messages", params)
    summaries: list[MailMessageSummary] = []

    for item in data.get("value") or []:
        msg_id = str(item.get("id", "")).strip()
        if not msg_id:
            continue
        sender_raw, _, _ = _format_graph_address(item.get("from"))
        summaries.append(
            MailMessageSummary(
                message_id=msg_id,
                provider="outlook",
                subject=str(item.get("subject", "") or "").strip() or "(No Subject)",
                sender=sender_raw or "Unknown Sender",
                date=str(item.get("receivedDateTime", "") or "").strip(),
                snippet=str(item.get("bodyPreview", "") or "").strip(),
            )
        )
    return summaries


def fetch_outlook_email(
    access_token: str,
    message_id: str,
    getter: Any | None = None,
) -> EmailData:
    """Fetch a single Outlook message with internet headers and normalize to EmailData."""
    if not message_id or not message_id.strip():
        raise MailFetchError("A valid Outlook message ID is required.")

    fetch = getter or _graph_get
    safe_id = quote(message_id.strip(), safe="")
    params = {
        "$select": "id,subject,from,replyTo,toRecipients,ccRecipients,receivedDateTime,body,bodyPreview,internetMessageHeaders",
    }
    data = fetch(access_token, f"/me/messages/{safe_id}", params)
    return parse_outlook_message_payload(data)
