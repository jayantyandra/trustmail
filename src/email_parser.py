"""Safe email parser for .eml files and copy-pasted email content.

All email content is treated strictly as untrusted data:
- HTML tags are stripped with stdlib HTMLParser (never rendered raw).
- URLs are extracted statically without making any network requests.
- Attachments are kept in memory with size limits and never executed.
"""

from __future__ import annotations

import email
import re
from email import policy
from email.message import EmailMessage
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from typing import Iterable

from src.models import AttachmentData, EmailData

MAX_ATTACHMENT_BYTES = 15 * 1024 * 1024  # 15 MB per attachment safety cap
MAX_ATTACHMENTS = 20

_URL_REGEX = re.compile(
    r"""(?ix)
    \b(
        (?:https?|hxxps?|ftp)://[^\s<>'"\)\]]+
        |
        www\.[^\s<>'"\)\]]+
    )
    """
)
_TRAILING_PUNCT = ".,;:!?'\")]}>"


class _HTMLTextExtractor(HTMLParser):
    """Lightweight HTML-to-text converter that also collects anchor href URLs."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._chunks: list[str] = []
        self.links: list[str] = []
        self._skip_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_lower = tag.lower()
        if tag_lower in {"script", "style", "noscript"}:
            self._skip_depth += 1
            return
        if tag_lower in {"br", "p", "div", "li", "tr", "h1", "h2", "h3", "h4"}:
            self._chunks.append("\n")
        if tag_lower == "a":
            for name, value in attrs:
                if name.lower() == "href" and value:
                    self.links.append(value.strip())

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in {"script", "style", "noscript"} and self._skip_depth > 0:
            self._skip_depth -= 1

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0 and data:
            self._chunks.append(data)

    def get_text(self) -> str:
        text = "".join(self._chunks)
        text = re.sub(r"[ \t]+", " ", text)
        text = re.sub(r"\n{3,}", "\n\n", text)
        return text.strip()


def _extract_domain(addr: str) -> str:
    if "@" not in addr:
        return ""
    return addr.rsplit("@", 1)[-1].strip().lower().strip(">.")


def _clean_url(url: str) -> str:
    return url.strip().rstrip(_TRAILING_PUNCT)


def extract_urls(text: str, extra_urls: Iterable[str] = ()) -> list[str]:
    """Extract unique URLs preserving order, without resolving or fetching them."""
    seen: set[str] = set()
    urls: list[str] = []

    candidates = list(extra_urls) + [m.group(1) for m in _URL_REGEX.finditer(text or "")]
    for raw in candidates:
        cleaned = _clean_url(raw)
        if not cleaned or len(cleaned) < 4:
            continue
        key = cleaned.lower()
        if key not in seen:
            seen.add(key)
            urls.append(cleaned)
    return urls


def html_to_text_and_links(html_content: str) -> tuple[str, list[str]]:
    """Safely convert HTML body to plain text and collect href URLs."""
    parser = _HTMLTextExtractor()
    try:
        parser.feed(html_content or "")
        parser.close()
    except Exception:
        # Fallback regex strip if HTML is malformed
        stripped = re.sub(r"<[^>]+>", " ", html_content or "")
        return re.sub(r"\s+", " ", stripped).strip(), []
    return parser.get_text(), parser.links


def _collect_headers(msg: EmailMessage) -> dict[str, list[str]]:
    headers: dict[str, list[str]] = {}
    for key, value in msg.raw_items():
        lk = key.lower()
        headers.setdefault(lk, []).append(str(value))
    return headers


def _extract_body_and_attachments(msg: EmailMessage) -> tuple[str, str, list[AttachmentData], list[str]]:
    plain_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[AttachmentData] = []
    warnings: list[str] = []

    parts = msg.walk() if msg.is_multipart() else [msg]
    for part in parts:
        if part.is_multipart():
            continue

        content_disposition = (part.get_content_disposition() or "").lower()
        content_type = (part.get_content_type() or "application/octet-stream").lower()
        filename = part.get_filename()

        is_attachment = (
            content_disposition == "attachment"
            or (filename is not None and content_type not in {"text/plain", "text/html"})
            or (content_disposition == "inline" and content_type.startswith("image/"))
        )

        if is_attachment:
            if len(attachments) >= MAX_ATTACHMENTS:
                warnings.append(f"Attachment limit ({MAX_ATTACHMENTS}) reached; extra attachment skipped.")
                continue
            payload = part.get_payload(decode=True) or b""
            if len(payload) > MAX_ATTACHMENT_BYTES:
                warnings.append(
                    f"Attachment '{filename or 'unnamed'}' exceeds {MAX_ATTACHMENT_BYTES // (1024 * 1024)} MB safety cap and was skipped."
                )
                continue
            attachments.append(
                AttachmentData(
                    filename=filename or f"attachment_{len(attachments) + 1}",
                    content_type=content_type,
                    size_bytes=len(payload),
                    payload=payload,
                    is_inline=(content_disposition == "inline"),
                )
            )
            continue

        try:
            content = part.get_content()
            if not isinstance(content, str):
                content = part.get_payload(decode=True).decode("utf-8", errors="replace")
        except Exception:
            raw_bytes = part.get_payload(decode=True) or b""
            content = raw_bytes.decode("utf-8", errors="replace")

        if content_type == "text/plain":
            plain_parts.append(content)
        elif content_type == "text/html":
            html_parts.append(content)

    body_text = "\n\n".join(p.strip() for p in plain_parts if p and p.strip())
    body_html = "\n\n".join(h.strip() for h in html_parts if h and h.strip())
    return body_text, body_html, attachments, warnings


def parse_eml_bytes(raw_bytes: bytes) -> EmailData:
    """Parse raw .eml bytes into a normalized EmailData object."""
    msg = email.message_from_bytes(raw_bytes, policy=policy.default)
    warnings: list[str] = []

    sender_raw = str(msg.get("From", "") or "")
    sender_name, sender_email = parseaddr(sender_raw)
    sender_email = sender_email.strip().lower()

    reply_to_raw = str(msg.get("Reply-To", "") or "")
    _, reply_to_email = parseaddr(reply_to_raw)
    reply_to_email = reply_to_email.strip().lower()

    recipients = [
        addr.strip().lower()
        for _, addr in getaddresses(msg.get_all("To", []) + msg.get_all("Cc", []))
        if addr
    ]

    subject = str(msg.get("Subject", "") or "").strip()
    date = str(msg.get("Date", "") or "").strip()
    headers = _collect_headers(msg)

    body_text, body_html, attachments, part_warnings = _extract_body_and_attachments(msg)
    warnings.extend(part_warnings)

    html_links: list[str] = []
    if body_html:
        html_text, html_links = html_to_text_and_links(body_html)
        if not body_text:
            body_text = html_text

    if not body_text and not body_html:
        warnings.append("Email appears to have an empty body.")

    urls = extract_urls(body_text + "\n" + body_html, extra_urls=html_links)

    return EmailData(
        source_type="eml",
        raw_text=raw_bytes.decode("utf-8", errors="replace"),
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
        attachments=attachments,
        parse_warnings=warnings,
    )


def _looks_like_raw_email_headers(text: str) -> bool:
    """Detect whether pasted text starts with RFC-style email headers."""
    head = "\n".join(text.splitlines()[:12])
    matches = re.findall(r"(?im)^(from|to|subject|date|reply-to|return-path|received):\s*", head)
    return len(matches) >= 2


def parse_pasted_email(
    raw_text: str,
    sender_override: str = "",
    reply_to_override: str = "",
    subject_override: str = "",
) -> EmailData:
    """Parse copy-pasted email content (either full raw headers+body or plain body)."""
    cleaned = (raw_text or "").strip()
    if cleaned and _looks_like_raw_email_headers(cleaned):
        email_data = parse_eml_bytes(cleaned.encode("utf-8", errors="replace"))
        email_data.source_type = "pasted"
    else:
        urls = extract_urls(cleaned)
        email_data = EmailData(
            source_type="pasted",
            raw_text=cleaned,
            body_text=cleaned,
            urls=urls,
        )

    if sender_override.strip():
        sender_raw = sender_override.strip()
        sender_name, sender_email = parseaddr(sender_raw)
        email_data.sender_raw = sender_raw
        email_data.sender_name = sender_name.strip()
        email_data.sender_email = sender_email.strip().lower()
        email_data.sender_domain = _extract_domain(email_data.sender_email)

    if reply_to_override.strip():
        reply_raw = reply_to_override.strip()
        _, reply_email = parseaddr(reply_raw)
        email_data.reply_to_raw = reply_raw
        email_data.reply_to_email = reply_email.strip().lower()
        email_data.reply_to_domain = _extract_domain(email_data.reply_to_email)

    if subject_override.strip():
        email_data.subject = subject_override.strip()

    if not email_data.body_text and not email_data.subject:
        email_data.parse_warnings.append("No email subject or body content was provided.")

    return email_data
