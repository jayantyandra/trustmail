"""Heuristic NLP analyzer for social-engineering and phishing language cues.

Clearly labeled as heuristic rule/pattern analysis (not a trained ML prediction).
Detects:
- Urgency & time pressure
- Threat / fear / consequence language
- Authority & impersonation cues
- Psychological manipulation (secrecy, flattery, reward/scarcity)
- Potentially malicious requests (credentials, OTP, wire transfer, gift cards, macros)
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from src.models import EmailData, Finding, ModuleResult


@dataclass(frozen=True)
class _PatternRule:
    category: str
    title: str
    severity: str
    weight: float
    pattern: re.Pattern[str]
    detail: str


_RULES: tuple[_PatternRule, ...] = (
    _PatternRule(
        category="urgency",
        title="Urgent time pressure detected",
        severity="medium",
        weight=16.0,
        pattern=re.compile(
            r"\b(within\s+\d+\s+(?:hour|hours|minute|minutes|day|days)|immediately|urgent(?:ly)?|"
            r"right\s+away|as\s+soon\s+as\s+possible|act\s+now|final\s+notice|last\s+chance|"
            r"expires?\s+(?:today|soon|tonight|in\s+\d+)|deadline\s+approaching|time[- ]sensitive)\b",
            re.IGNORECASE,
        ),
        detail="Phishing emails pressure recipients to act quickly before verifying legitimacy.",
    ),
    _PatternRule(
        category="threat",
        title="Account suspension or penalty threat",
        severity="high",
        weight=22.0,
        pattern=re.compile(
            r"\b(account\s+(?:will\s+be\s+)?(?:suspended|locked|disabled|terminated|closed|restricted)|"
            r"unauthorized\s+(?:access|activity|login|attempt|transaction)|"
            r"legal\s+action|penalty|permanently\s+deleted|lose\s+access|security\s+breach|"
            r"compromised\s+account|failed\s+delivery)\b",
            re.IGNORECASE,
        ),
        detail="Fear of losing access or facing penalties is a classic social-engineering tactic.",
    ),
    _PatternRule(
        category="credential_request",
        title="Credential or authentication request",
        severity="high",
        weight=26.0,
        pattern=re.compile(
            r"\b(verify\s+your\s+(?:account|identity|password|email|credentials|login)|"
            r"confirm\s+your\s+(?:password|identity|account|details|login)|"
            r"reset\s+your\s+password|enter\s+your\s+(?:password|pin|otp|code|credentials)|"
            r"one[- ]time\s+(?:password|code|passcode)|2fa\s+code|mfa\s+code|login\s+credentials)\b",
            re.IGNORECASE,
        ),
        detail="Legitimate organizations rarely ask you to verify passwords or OTP codes via email links.",
    ),
    _PatternRule(
        category="financial_request",
        title="Sensitive financial or payment request",
        severity="high",
        weight=25.0,
        pattern=re.compile(
            r"\b(wire\s+transfer|gift\s+cards?|itunes\s+cards?|steam\s+cards?|google\s+play\s+cards?|"
            r"crypto(?:currency)?|bitcoin|usdt|bank\s+details|routing\s+number|cvv|"
            r"credit\s+card\s+number|overdue\s+invoice|process\s+this\s+payment|urgent\s+payment)\b",
            re.IGNORECASE,
        ),
        detail="Unexpected payment, wire transfer, gift card, or banking detail requests are high-risk.",
    ),
    _PatternRule(
        category="secrecy",
        title="Secrecy or bypass-verification language",
        severity="high",
        weight=22.0,
        pattern=re.compile(
            r"\b(keep\s+this\s+(?:confidential|between\s+us|quiet)|do\s+not\s+(?:tell|share|inform|discuss)|"
            r"handle\s+this\s+discreetly|are\s+you\s+available\s+right\s+now|"
            r"reply\s+directly\s+to\s+this\s+email\s+only|don't\s+call\s+me)\b",
            re.IGNORECASE,
        ),
        detail="Requests for secrecy often aim to prevent out-of-band verification with colleagues or IT.",
    ),
    _PatternRule(
        category="authority",
        title="Authority or institutional impersonation cue",
        severity="medium",
        weight=12.0,
        pattern=re.compile(
            r"\b(it\s+(?:helpdesk|department|security|support)|security\s+team|compliance\s+team|"
            r"human\s+resources|payroll\s+department|chief\s+executive|ceo|managing\s+director|"
            r"tax\s+authority|internal\s+revenue|fraud\s+department)\b",
            re.IGNORECASE,
        ),
        detail="References to authority figures or security teams should be independently verified.",
    ),
    _PatternRule(
        category="reward",
        title="Lure or reward incentive language",
        severity="medium",
        weight=14.0,
        pattern=re.compile(
            r"\b(you\s+have\s+(?:won|been\s+selected)|congratulations!?\s+you|"
            r"claim\s+your\s+(?:prize|reward|bonus|refund)|unclaimed\s+(?:funds|refund)|"
            r"free\s+gift|exclusive\s+offer\s+expires)\b",
            re.IGNORECASE,
        ),
        detail="Unexpected prizes, refunds, or bonuses are common lures in phishing emails.",
    ),
    _PatternRule(
        category="macro_lure",
        title="Attachment macro or editing-enable lure",
        severity="high",
        weight=24.0,
        pattern=re.compile(
            r"\b(enable\s+(?:editing|content|macros)|open\s+the\s+attached\s+(?:invoice|document|file)|"
            r"view\s+protected\s+document|protected\s+attachment|download\s+the\s+attachment\s+to\s+verify)\b",
            re.IGNORECASE,
        ),
        detail="Instructions to enable macros or editing in attached files are a common malware delivery vector.",
    ),
)


def analyze_nlp(email_data: EmailData) -> ModuleResult:
    """Run heuristic NLP pattern analysis on email subject and body."""
    text = email_data.combined_text
    if not text.strip():
        return ModuleResult(
            module_name="nlp_analyzer",
            display_name="NLP Language Analysis",
            status="unavailable",
            method="heuristic",
            risk_score=None,
            confidence=None,
            label="No Text Available",
            summary="No email subject or body text was provided for NLP analysis.",
        )

    findings: list[Finding] = []
    highlights: list[str] = []
    category_hits: dict[str, int] = {}
    score = 0.0

    for rule in _RULES:
        matches = []
        seen_lower: set[str] = set()
        for m in rule.pattern.finditer(text):
            phrase = m.group(0).strip()
            key = phrase.lower()
            if key not in seen_lower:
                seen_lower.add(key)
                matches.append(phrase)
        if not matches:
            continue

        category_hits[rule.category] = len(matches)
        # Diminishing bonus for multiple matches within the same category
        contribution = min(rule.weight * 1.4, rule.weight + (len(matches) - 1) * 4.0)
        score += contribution
        highlights.extend(matches[:4])

        findings.append(
            Finding(
                category=rule.category,
                severity=rule.severity,  # type: ignore[arg-type]
                title=rule.title,
                detail=rule.detail,
                evidence=", ".join(f'"{m}"' for m in matches[:4]),
                score_impact=round(contribution, 1),
                source_module="nlp_analyzer",
            )
        )

    # Generic impersonal greeting often paired with urgency/threats
    if re.search(r"(?im)^\s*(dear\s+(?:customer|user|valued\s+member|account\s+holder|client)|hello\s+user)\b", text):
        if category_hits:
            score += 8.0
            findings.append(
                Finding(
                    category="impersonation",
                    severity="low",
                    title="Generic impersonal greeting",
                    detail="Combined with other pressure cues, generic greetings can indicate bulk phishing.",
                    evidence="Generic greeting detected",
                    score_impact=8.0,
                    source_module="nlp_analyzer",
                )
            )

    # Excessive exclamation marks or ALL-CAPS urgency
    exclamations = text.count("!")
    if exclamations >= 4:
        score += 6.0
        findings.append(
            Finding(
                category="urgency",
                severity="low",
                title="Excessive exclamation marks",
                detail=f"Found {exclamations} exclamation marks, which may reflect emotional pressure.",
                score_impact=6.0,
                source_module="nlp_analyzer",
            )
        )

    final_score = min(100.0, score)
    if final_score >= 60:
        label = "Strong Social-Engineering Signals"
    elif final_score >= 25:
        label = "Moderate Suspicious Language"
    else:
        label = "Minimal Suspicious Language"

    return ModuleResult(
        module_name="nlp_analyzer",
        display_name="NLP Language Analysis",
        status="ok",
        method="heuristic",
        risk_score=round(final_score, 1),
        confidence=0.7,
        label=label,
        summary=(
            f"Rule-based NLP scan found {len(findings)} suspicious language category signal(s) "
            f"across {len(text.split())} words. (Heuristic analysis, not a trained ML prediction.)"
        ),
        findings=findings,
        highlights=list(dict.fromkeys(highlights)),
        metadata={"category_hits": category_hits, "word_count": len(text.split())},
    )
