"""Read-only email provider integrations for TrustMail (Gmail & Outlook)."""

from __future__ import annotations

from dataclasses import dataclass


class MailAuthError(RuntimeError):
    """Raised when OAuth configuration or authentication fails safely."""


class MailFetchError(RuntimeError):
    """Raised when fetching messages from a mailbox provider fails safely."""


@dataclass(frozen=True)
class MailMessageSummary:
    """Lightweight metadata row for selecting a recent email in the UI."""

    message_id: str
    provider: str  # "gmail" | "outlook"
    subject: str
    sender: str
    date: str
    snippet: str = ""
