"""Offline heuristic URL analyzer.

Strictly passive: never resolves DNS, never fetches URLs, and never visits
any destination. Defanged URLs (e.g., hxxps://) are normalized for inspection only.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

from src.models import EmailData, Finding, ModuleResult

_SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "click", "link", "gq", "tk", "ml", "cf", "ga",
    "work", "support", "security", "account", "verify", "rest", "cyou", "cfd",
    "sbs", "icu", "buzz", "loan", "shop", "live",
}

_URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "shorturl.at", "cutt.ly", "rb.gy", "tiny.cc",
}

_SUSPICIOUS_PATH_KEYWORDS = {
    "login", "signin", "sign-in", "verify", "verification", "update", "secure",
    "account", "password", "reset", "confirm", "banking", "wallet", "invoice",
    "payment", "credential", "webscr", "sso", "mfa", "otp", "unlock",
}

_HIGH_VALUE_BRANDS = {
    "microsoft", "office365", "outlook", "google", "gmail", "apple", "icloud",
    "amazon", "paypal", "netflix", "chase", "bankofamerica", "wellsfargo",
    "citibank", "dhl", "fedex", "ups", "dropbox", "docusign", "github", "linkedin",
    "sbi", "hdfc", "icici", "axisbank", "paytm", "jntuk",
}


def _normalize_url(raw_url: str) -> str:
    url = raw_url.strip()
    if url.lower().startswith("hxxp://"):
        url = "http://" + url[7:]
    elif url.lower().startswith("hxxps://"):
        url = "https://" + url[8:]
    elif url.lower().startswith("www."):
        url = "http://" + url
    return url


def _is_ip_host(host: str) -> bool:
    clean = host.strip("[]")
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def _base_domain(host: str) -> str:
    """Best-effort registrable domain extraction without external PSL dependency."""
    parts = [p for p in host.lower().strip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    # Handle common two-level public suffixes like .co.uk, .ac.in, .co.in
    if len(parts[-1]) == 2 and parts[-2] in {"co", "ac", "gov", "org", "edu", "net", "com"}:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def analyze_single_url(raw_url: str, sender_domain: str = "") -> tuple[float, list[Finding], dict]:
    """Analyze a single URL statically and return (url_risk_score, findings, details)."""
    normalized = _normalize_url(raw_url)
    findings: list[Finding] = []
    score = 0.0
    details: dict = {"original": raw_url, "scheme": "", "host": "", "base_domain": ""}

    if raw_url.lower().startswith(("javascript:", "data:", "vbscript:", "file:")):
        score = 95.0
        findings.append(
            Finding(
                category="url",
                severity="critical",
                title="Dangerous URI scheme detected",
                detail=f"URL uses an unsafe scheme ({raw_url.split(':', 1)[0].lower()}:) that can execute local or script payloads.",
                evidence=raw_url[:140],
                score_impact=50.0,
                source_module="url_analyzer",
            )
        )
        return score, findings, details

    parsed = urlparse(normalized)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    path_query = f"{parsed.path or ''}?{parsed.query or ''}".lower()
    base = _base_domain(host) if host and not _is_ip_host(host) else host

    details.update({"scheme": scheme, "host": host, "base_domain": base})

    if not host:
        return 0.0, findings, details

    # Raw IP address in URL
    if _is_ip_host(host):
        score += 40
        findings.append(
            Finding(
                category="url",
                severity="high",
                title="URL uses raw IP address",
                detail="Legitimate emails rarely link directly to bare IP addresses instead of domain names.",
                evidence=raw_url[:140],
                score_impact=35.0,
                source_module="url_analyzer",
            )
        )

    # Userinfo '@' obfuscation
    if "@" in (parsed.netloc or ""):
        score += 35
        findings.append(
            Finding(
                category="url",
                severity="high",
                title="URL contains '@' obfuscation",
                detail="Text before '@' in a URL is ignored by browsers as username info, masking the real host.",
                evidence=raw_url[:140],
                score_impact=30.0,
                source_module="url_analyzer",
            )
        )

    # Punycode / IDN homograph indicator
    if "xn--" in host:
        score += 35
        findings.append(
            Finding(
                category="url",
                severity="high",
                title="Punycode (internationalized) domain detected",
                detail="Punycode domains (`xn--`) are sometimes used in lookalike homograph attacks.",
                evidence=host,
                score_impact=30.0,
                source_module="url_analyzer",
            )
        )

    # Non-HTTPS
    if scheme == "http":
        score += 12
        findings.append(
            Finding(
                category="url",
                severity="low",
                title="Unencrypted HTTP link",
                detail="The link uses HTTP rather than HTTPS.",
                evidence=raw_url[:140],
                score_impact=10.0,
                source_module="url_analyzer",
            )
        )

    # Suspicious TLD
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld in _SUSPICIOUS_TLDS:
        score += 22
        findings.append(
            Finding(
                category="url",
                severity="medium",
                title=f"Suspicious top-level domain (.{tld})",
                detail=f"The `.{tld}` TLD is frequently abused in low-cost phishing campaigns.",
                evidence=host,
                score_impact=18.0,
                source_module="url_analyzer",
            )
        )

    # URL shortener
    if base in _URL_SHORTENERS:
        score += 18
        findings.append(
            Finding(
                category="url",
                severity="medium",
                title="Shortened URL obscures destination",
                detail="URL shorteners hide the actual target domain; verify before clicking.",
                evidence=raw_url[:140],
                score_impact=15.0,
                source_module="url_analyzer",
            )
        )

    # Excessive subdomains
    subdomain_count = max(0, len(host.split(".")) - 2)
    if subdomain_count >= 3 and not _is_ip_host(host):
        score += 20
        findings.append(
            Finding(
                category="url",
                severity="medium",
                title="Excessive subdomains in URL",
                detail=f"Host `{host}` has {subdomain_count} subdomain levels, which can hide the real registrable domain (`{base}`).",
                evidence=host,
                score_impact=16.0,
                source_module="url_analyzer",
            )
        )

    # Brand impersonation in subdomain/host outside official domain
    for brand in _HIGH_VALUE_BRANDS:
        if brand in host and brand not in base.split(".")[0]:
            score += 30
            findings.append(
                Finding(
                    category="url",
                    severity="high",
                    title=f"Possible brand impersonation in URL ({brand})",
                    detail=f"The brand token `{brand}` appears in `{host}`, but the registrable domain is `{base}`.",
                    evidence=host,
                    score_impact=25.0,
                    source_module="url_analyzer",
                )
            )
            break

    # Suspicious path/query keywords
    matched_kw = sorted({kw for kw in _SUSPICIOUS_PATH_KEYWORDS if kw in path_query})
    if matched_kw:
        pts = min(20, 8 + 4 * len(matched_kw))
        score += pts
        findings.append(
            Finding(
                category="url",
                severity="medium" if len(matched_kw) >= 2 else "low",
                title="Credential/action keywords in URL path",
                detail=f"URL path/query contains security-sensitive keywords: {', '.join(matched_kw[:5])}.",
                evidence=raw_url[:140],
                score_impact=float(pts),
                source_module="url_analyzer",
            )
        )

    # Very long URL
    if len(raw_url) > 120:
        score += 10
        findings.append(
            Finding(
                category="url",
                severity="low",
                title="Unusually long URL",
                detail=f"URL length is {len(raw_url)} characters; long links can hide tracking or redirect parameters.",
                evidence=raw_url[:100] + "...",
                score_impact=8.0,
                source_module="url_analyzer",
            )
        )

    # Sender domain vs URL domain mismatch (informational/low unless combined with action keywords)
    if sender_domain and base and not _is_ip_host(host):
        sender_base = _base_domain(sender_domain)
        if sender_base and sender_base != base and base not in {"example.com", "example.org", "example.net"}:
            if matched_kw:
                score += 15
                findings.append(
                    Finding(
                        category="url",
                        severity="medium",
                        title="URL domain differs from sender domain",
                        detail=f"Sender domain is `{sender_base}` while action link points to `{base}`.",
                        evidence=f"{sender_base} != {base}",
                        score_impact=12.0,
                        source_module="url_analyzer",
                    )
                )

    return min(100.0, score), findings, details


def analyze_urls(email_data: EmailData, extra_urls: list[str] | None = None) -> ModuleResult:
    """Analyze all extracted URLs from an email (and optionally attachments/QR codes)."""
    all_urls: list[str] = []
    seen: set[str] = set()
    for url in list(email_data.urls) + list(extra_urls or []):
        key = url.strip().lower()
        if key and key not in seen:
            seen.add(key)
            all_urls.append(url.strip())

    if not all_urls:
        return ModuleResult(
            module_name="url_analyzer",
            display_name="URL Analysis",
            status="ok",
            method="heuristic",
            risk_score=0.0,
            confidence=0.6,
            label="No URLs Found",
            summary="No URLs were detected in the email body or HTML links. No external sites were visited.",
            metadata={"url_count": 0, "analyzed_urls": []},
        )

    findings: list[Finding] = []
    analyzed: list[dict] = []
    url_scores: list[float] = []
    highlights: list[str] = []

    for url in all_urls:
        score, url_findings, details = analyze_single_url(url, email_data.sender_domain)
        url_scores.append(score)
        details["risk_score"] = round(score, 1)
        analyzed.append(details)
        findings.extend(url_findings)
        if score >= 25:
            highlights.append(url)

    max_score = max(url_scores) if url_scores else 0.0
    # Slight bump if multiple suspicious URLs appear together
    suspicious_count = sum(1 for s in url_scores if s >= 30)
    combined = min(100.0, max_score + max(0, suspicious_count - 1) * 8.0)

    if combined >= 60:
        label = "Suspicious URLs Detected"
    elif combined >= 25:
        label = "Moderate URL Risk"
    else:
        label = "Low URL Risk"

    return ModuleResult(
        module_name="url_analyzer",
        display_name="URL Analysis",
        status="ok",
        method="heuristic",
        risk_score=round(combined, 1),
        confidence=0.75,
        label=label,
        summary=(
            f"Statically analyzed {len(all_urls)} URL(s) without visiting them. "
            f"{suspicious_count} URL(s) showed moderate-to-high phishing indicators."
        ),
        findings=findings,
        highlights=highlights,
        metadata={"url_count": len(all_urls), "suspicious_count": suspicious_count, "analyzed_urls": analyzed},
    )
