"""Heuristic sender identity and email authentication header analyzer.

Evaluates:
- Sender vs Reply-To address/domain mismatch
- Display name spoofing (brand or email address embedded in display name)
- Lookalike/typosquatting domains (simple edit distance against known brands)
- SPF / DKIM / DMARC results from Authentication-Results headers
  (with explicit caveat that pasted headers cannot be cryptographically verified)
"""

from __future__ import annotations

import re

from src.models import EmailData, Finding, ModuleResult

_FREE_EMAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com",
    "icloud.com", "protonmail.com", "proton.me", "aol.com", "zoho.com",
    "mail.com", "yandex.com",
}

_IMPERSONATION_TARGETS = {
    "microsoft": "microsoft.com",
    "office 365": "microsoft.com",
    "outlook": "outlook.com",
    "google": "google.com",
    "apple": "apple.com",
    "amazon": "amazon.com",
    "paypal": "paypal.com",
    "netflix": "netflix.com",
    "docusign": "docusign.com",
    "dhl": "dhl.com",
    "fedex": "fedex.com",
    "chase": "chase.com",
    "bank of america": "bankofamerica.com",
    "hdfc": "hdfcbank.com",
    "icici": "icicibank.com",
    "sbi": "sbi.co.in",
    "jntuk": "jntuk.edu.in",
}

_BRAND_ROOTS = [
    "microsoft", "google", "amazon", "paypal", "apple", "netflix",
    "docusign", "linkedin", "github", "dropbox", "outlook", "hdfcbank",
    "icicibank", "jntuk",
]


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _normalize_homoglyphs(text: str) -> str:
    return (
        text.lower()
        .replace("0", "o")
        .replace("1", "l")
        .replace("rn", "m")
        .replace("vv", "w")
        .replace("!", "i")
        .replace("-", "")
    )


def _parse_auth_results(headers: dict[str, list[str]]) -> dict[str, str]:
    """Extract SPF, DKIM, DMARC verdicts from Authentication-Results / Received-SPF headers."""
    verdicts: dict[str, str] = {}
    auth_lines = headers.get("authentication-results", []) + headers.get("arc-authentication-results", [])
    combined = " ; ".join(auth_lines).lower()

    for mech in ("spf", "dkim", "dmarc"):
        match = re.search(rf"\b{mech}\s*=\s*(pass|fail|softfail|hardfail|neutral|none|temperror|permerror|bestguesspass)\b", combined)
        if match:
            verdicts[mech] = match.group(1)

    if "spf" not in verdicts:
        received_spf = " ".join(headers.get("received-spf", [])).lower().strip()
        if received_spf:
            first_word = received_spf.split()[0].strip(":;")
            if first_word in {"pass", "fail", "softfail", "neutral", "none", "temperror", "permerror"}:
                verdicts["spf"] = first_word

    return verdicts


def analyze_sender(email_data: EmailData) -> ModuleResult:
    """Analyze sender headers, mismatches, spoofing cues, and auth results."""
    findings: list[Finding] = []
    highlights: list[str] = []
    score = 0.0

    has_sender = bool(email_data.sender_email or email_data.sender_raw)
    has_auth_headers = bool(
        email_data.headers.get("authentication-results")
        or email_data.headers.get("arc-authentication-results")
        or email_data.headers.get("received-spf")
    )

    if not has_sender and not has_auth_headers:
        return ModuleResult(
            module_name="sender_analyzer",
            display_name="Sender & Auth Analysis",
            status="unavailable",
            method="heuristic",
            risk_score=None,
            confidence=None,
            label="Sender Headers Unavailable",
            summary=(
                "No From/Reply-To or authentication headers were provided. "
                "Upload a .eml file or paste full email headers for sender spoofing checks."
            ),
            metadata={"auth_verdicts": {}},
        )

    sender_domain = email_data.sender_domain.lower()
    reply_domain = email_data.reply_to_domain.lower()
    sender_name_lower = email_data.sender_name.lower()

    # 1. Sender vs Reply-To mismatch
    if email_data.reply_to_email and email_data.sender_email:
        if email_data.reply_to_email != email_data.sender_email:
            if reply_domain and sender_domain and reply_domain != sender_domain:
                score += 32
                findings.append(
                    Finding(
                        category="sender",
                        severity="high",
                        title="Sender and Reply-To domain mismatch",
                        detail=(
                            f"Email appears from `{email_data.sender_email}`, but replies go to "
                            f"`{email_data.reply_to_email}` on a different domain."
                        ),
                        evidence=f"From: {email_data.sender_email} | Reply-To: {email_data.reply_to_email}",
                        score_impact=30.0,
                        source_module="sender_analyzer",
                    )
                )
                highlights.append(email_data.reply_to_email)
            else:
                score += 12
                findings.append(
                    Finding(
                        category="sender",
                        severity="low",
                        title="Reply-To address differs from From address",
                        detail=f"From is `{email_data.sender_email}` and Reply-To is `{email_data.reply_to_email}`.",
                        evidence=email_data.reply_to_email,
                        score_impact=10.0,
                        source_module="sender_analyzer",
                    )
                )

    # 2. Display name contains a different email address
    embedded_email = re.search(r"[\w.+-]+@[\w-]+\.[\w.-]+", email_data.sender_name)
    if embedded_email and embedded_email.group(0).lower() != email_data.sender_email:
        score += 28
        findings.append(
            Finding(
                category="sender",
                severity="high",
                title="Display name embeds a different email address",
                detail="Attackers place a trusted email address inside the display name to trick recipients.",
                evidence=email_data.sender_raw,
                score_impact=25.0,
                source_module="sender_analyzer",
            )
        )
        highlights.append(email_data.sender_name)

    # 3. Display name brand impersonation
    if sender_name_lower and sender_domain:
        for brand_label, official_domain in _IMPERSONATION_TARGETS.items():
            if brand_label in sender_name_lower and official_domain not in sender_domain:
                severity = "high" if sender_domain in _FREE_EMAIL_DOMAINS else "medium"
                pts = 30.0 if sender_domain in _FREE_EMAIL_DOMAINS else 22.0
                score += pts
                findings.append(
                    Finding(
                        category="sender",
                        severity=severity,
                        title=f"Possible brand impersonation in display name ({brand_label.title()})",
                        detail=(
                            f"Display name mentions `{brand_label.title()}`, but the actual sender domain "
                            f"is `{sender_domain}` (not `{official_domain}`)."
                        ),
                        evidence=email_data.sender_raw,
                        score_impact=pts,
                        source_module="sender_analyzer",
                    )
                )
                break

    # 4. Homoglyph / typosquatting check on sender domain
    if sender_domain:
        domain_label = sender_domain.split(".")[0]
        normalized = _normalize_homoglyphs(domain_label)
        for brand in _BRAND_ROOTS:
            if domain_label == brand:
                break
            if normalized == brand and domain_label != brand:
                score += 35
                findings.append(
                    Finding(
                        category="sender",
                        severity="high",
                        title=f"Homoglyph / lookalike domain mimicking '{brand}'",
                        detail=f"Domain label `{domain_label}` visually resembles `{brand}` using character substitution.",
                        evidence=sender_domain,
                        score_impact=32.0,
                        source_module="sender_analyzer",
                    )
                )
                highlights.append(sender_domain)
                break
            if abs(len(domain_label) - len(brand)) <= 2 and len(brand) >= 5:
                dist = _levenshtein(domain_label, brand)
                if 1 <= dist <= 2 and not domain_label.endswith(brand):
                    score += 24
                    findings.append(
                        Finding(
                            category="sender",
                            severity="medium",
                            title=f"Potential typosquatting domain near '{brand}'",
                            detail=f"Sender domain `{sender_domain}` is {dist} edit(s) away from `{brand}`.",
                            evidence=sender_domain,
                            score_impact=20.0,
                            source_module="sender_analyzer",
                        )
                    )
                    highlights.append(sender_domain)
                    break

        if "xn--" in sender_domain:
            score += 30
            findings.append(
                Finding(
                    category="sender",
                    severity="high",
                    title="Sender uses punycode domain",
                    detail="Punycode sender domains can disguise lookalike non-ASCII characters.",
                    evidence=sender_domain,
                    score_impact=28.0,
                    source_module="sender_analyzer",
                )
            )

    # 5. Free email provider for corporate/security-like display names
    if sender_domain in _FREE_EMAIL_DOMAINS and re.search(
        r"\b(support|security|admin|it desk|helpdesk|payroll|hr|billing|accounts)\b",
        sender_name_lower,
    ):
        score += 18
        findings.append(
            Finding(
                category="sender",
                severity="medium",
                title="Institutional display name using free email provider",
                detail=f"Sender claims to be `{email_data.sender_name}` but uses free provider `{sender_domain}`.",
                evidence=email_data.sender_raw,
                score_impact=16.0,
                source_module="sender_analyzer",
            )
        )

    # 6. SPF / DKIM / DMARC header evaluation
    auth_verdicts = _parse_auth_results(email_data.headers)
    if auth_verdicts:
        for mech in ("spf", "dkim", "dmarc"):
            verdict = auth_verdicts.get(mech)
            if not verdict:
                continue
            if verdict in {"fail", "hardfail", "permerror"}:
                score += 22
                findings.append(
                    Finding(
                        category="auth",
                        severity="high",
                        title=f"{mech.upper()} authentication failed ({verdict})",
                        detail=(
                            f"Header reports `{mech}={verdict}`. Note: header values are only trustworthy "
                            "when added by your receiving mail server."
                        ),
                        evidence=f"{mech}={verdict}",
                        score_impact=20.0,
                        source_module="sender_analyzer",
                    )
                )
            elif verdict == "softfail":
                score += 12
                findings.append(
                    Finding(
                        category="auth",
                        severity="medium",
                        title=f"{mech.upper()} softfail",
                        detail=f"Header reports `{mech}=softfail`, indicating the sending server may not be authorized.",
                        evidence=f"{mech}={verdict}",
                        score_impact=10.0,
                        source_module="sender_analyzer",
                    )
                )
            elif verdict == "pass":
                findings.append(
                    Finding(
                        category="auth",
                        severity="info",
                        title=f"{mech.upper()} passed (reported in header)",
                        detail=(
                            f"Header reports `{mech}=pass`. Remember: passing auth alone does not guarantee "
                            "safety, and pasted headers cannot be cryptographically verified."
                        ),
                        evidence=f"{mech}={verdict}",
                        score_impact=0.0,
                        source_module="sender_analyzer",
                    )
                )
    else:
        findings.append(
            Finding(
                category="auth",
                severity="info",
                title="No SPF/DKIM/DMARC headers present",
                detail="Authentication-Results headers were not available, so mail authentication could not be evaluated.",
                source_module="sender_analyzer",
            )
        )

    final_score = min(100.0, score)
    if final_score >= 55:
        label = "High Sender Risk"
    elif final_score >= 25:
        label = "Suspicious Sender Indicators"
    else:
        label = "No Major Sender Anomalies"

    return ModuleResult(
        module_name="sender_analyzer",
        display_name="Sender & Auth Analysis",
        status="ok",
        method="heuristic",
        risk_score=round(final_score, 1),
        confidence=0.72 if auth_verdicts else 0.6,
        label=label,
        summary=(
            f"Evaluated sender `{email_data.sender_email or 'unknown'}`"
            f"{' and auth headers (' + ', '.join(f'{k}={v}' for k, v in auth_verdicts.items()) + ')' if auth_verdicts else ' (no auth headers available)'}."
        ),
        findings=findings,
        highlights=highlights,
        metadata={
            "sender_email": email_data.sender_email,
            "reply_to_email": email_data.reply_to_email,
            "auth_verdicts": auth_verdicts,
        },
    )
