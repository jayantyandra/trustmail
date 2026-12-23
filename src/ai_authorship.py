"""Independent AI authorship estimator (stylometric heuristics).

CRITICAL DESIGN RULE:
- Never feeds into the phishing risk score.
- Never labels an email as phishing solely because it appears AI-generated.
- Supports an explicit `Uncertain` result whenever text is too short or signals are mixed.
- Clearly marked as `method="heuristic"` (stylometric indicator analysis, not a neural detector).
"""

from __future__ import annotations

import math
import re

from src.models import AuthorshipResult, EmailData, Finding

_MIN_WORDS_FOR_ESTIMATE = 40

# Common formulaic transitions / corporate-LLM phrasing (not proof on their own!)
_AI_PHRASE_PATTERNS = [
    r"\bi hope this email finds you well\b",
    r"\bi trust this message finds you well\b",
    r"\bkindly be advised\b",
    r"\bplease do not hesitate to\b",
    r"\bplease rest assured\b",
    r"\bwe appreciate your prompt attention\b",
    r"\byour prompt cooperation\b",
    r"\bfurthermore,\b",
    r"\bmoreover,\b",
    r"\badditionally,\b",
    r"\bin order to ensure\b",
    r"\bseamless(?:ly)?\b",
    r"\bdelve\b",
    r"\bit is important to note\b",
    r"\bthank you for your understanding and cooperation\b",
    r"\bwe regret any inconvenience\b",
    r"\bshould you have any questions\b",
    r"\bat your earliest convenience\b",
    r"\bensure uninterrupted access\b",
    r"\bfor your convenience\b",
]

_HUMAN_CASUAL_MARKERS = [
    r"\b(hey|hiya|yo|thx|tx|btw|fyi|asap|tbh|idk|gonna|wanna|kinda|sorta)\b",
    r"\b(didn't|won't|can't|isn't|aren't|doesn't|haven't|i'm|i'll|we're|you're|don't)\b",
    r"([!?])\1+",
    r"\b(haha|lol|oops|ugh|meh)\b",
]


def _split_sentences(text: str) -> list[str]:
    cleaned = re.sub(r"https?://\S+|hxxps?://\S+", " URL ", text)
    raw = re.split(r"(?<=[.!?])\s+|\n{2,}", cleaned.strip())
    return [s.strip() for s in raw if len(s.split()) >= 3]


def _word_tokens(text: str) -> list[str]:
    return re.findall(r"[A-Za-z']+", text.lower())


def _std_dev(values: list[float]) -> float:
    if len(values) < 2:
        return 0.0
    mean = sum(values) / len(values)
    variance = sum((v - mean) ** 2 for v in values) / len(values)
    return math.sqrt(variance)


def estimate_ai_authorship(email_data: EmailData) -> AuthorshipResult:
    """Independently estimate whether email prose looks human-like, AI-like, or uncertain."""
    text = (email_data.body_text or "").strip()
    words = _word_tokens(text)
    word_count = len(words)

    if word_count < _MIN_WORDS_FOR_ESTIMATE:
        return AuthorshipResult(
            status="uncertain",
            method="heuristic",
            label="Uncertain",
            ai_likelihood_score=None,
            summary=(
                f"Text is too short ({word_count} words; minimum {_MIN_WORDS_FOR_ESTIMATE} recommended) "
                "for a reliable stylometric AI-authorship estimate."
            ),
            metrics={"word_count": float(word_count)},
        )

    sentences = _split_sentences(text)
    sentence_lengths = [float(len(_word_tokens(s))) for s in sentences]
    avg_sent_len = (sum(sentence_lengths) / len(sentence_lengths)) if sentence_lengths else float(word_count)
    sent_len_std = _std_dev(sentence_lengths)
    burstiness_cv = (sent_len_std / avg_sent_len) if avg_sent_len > 0 else 0.0

    unique_words = len(set(words))
    type_token_ratio = unique_words / max(1, word_count)

    # Phrase densities
    lower_text = text.lower()
    ai_phrase_hits = [
        m.group(0)
        for pat in _AI_PHRASE_PATTERNS
        for m in [re.search(pat, lower_text)]
        if m
    ]
    human_hits = []
    for pat in _HUMAN_CASUAL_MARKERS:
        human_hits.extend(m.group(0) for m in re.finditer(pat, lower_text))

    contraction_hits = len(
        re.findall(r"\b[a-z]+'(?:t|s|re|ve|ll|d|m)\b", lower_text)
    )
    contraction_rate = contraction_hits / max(1, word_count)

    # Weighted heuristic score centered at 50 (neutral/uncertain)
    score = 50.0
    signals: list[Finding] = []

    # 1. Formulaic / polished LLM-style phrases
    if len(ai_phrase_hits) >= 2:
        delta = min(26.0, 8.0 * len(ai_phrase_hits))
        score += delta
        signals.append(
            Finding(
                category="authorship",
                severity="info",
                title=f"Formulaic phrasing density ({len(ai_phrase_hits)} matches)",
                detail=(
                    "Email contains multiple polished, template-like transitions common in AI-assisted writing "
                    "(and also in formal corporate templates)."
                ),
                evidence=", ".join(f'"{p}"' for p in ai_phrase_hits[:5]),
                score_impact=delta,
                source_module="ai_authorship",
            )
        )
    elif len(ai_phrase_hits) == 1:
        score += 5.0
        signals.append(
            Finding(
                category="authorship",
                severity="info",
                title="Single formal template phrase observed",
                detail="One formal phrase is weak evidence on its own.",
                evidence=f'"{ai_phrase_hits[0]}"',
                score_impact=5.0,
                source_module="ai_authorship",
            )
        )

    # 2. Low burstiness (uniform sentence length)
    if len(sentence_lengths) >= 4:
        if burstiness_cv < 0.30:
            score += 14.0
            signals.append(
                Finding(
                    category="authorship",
                    severity="info",
                    title="Uniform sentence lengths (low burstiness)",
                    detail=(
                        f"Sentence length coefficient of variation is {burstiness_cv:.2f}; "
                        "uniform cadence is sometimes seen in AI-generated text."
                    ),
                    evidence=f"avg={avg_sent_len:.1f} words, std={sent_len_std:.1f}",
                    score_impact=14.0,
                    source_module="ai_authorship",
                )
            )
        elif burstiness_cv > 0.58:
            score -= 12.0
            signals.append(
                Finding(
                    category="authorship",
                    severity="info",
                    title="Varied sentence cadence (higher burstiness)",
                    detail=(
                        f"Sentence length CV is {burstiness_cv:.2f}, typical of more spontaneous human writing."
                    ),
                    evidence=f"avg={avg_sent_len:.1f} words, std={sent_len_std:.1f}",
                    score_impact=-12.0,
                    source_module="ai_authorship",
                )
            )

    # 3. Contraction rate and casual markers
    if contraction_rate >= 0.025 or len(human_hits) >= 4:
        delta = -14.0
        score += delta
        signals.append(
            Finding(
                category="authorship",
                severity="info",
                title="Natural contractions / informal markers",
                detail=(
                    f"Contraction rate is {contraction_rate * 100:.1f}% with {len(human_hits)} casual/conversational marker(s)."
                ),
                score_impact=delta,
                source_module="ai_authorship",
            )
        )
    elif word_count >= 70 and contraction_hits == 0:
        score += 10.0
        signals.append(
            Finding(
                category="authorship",
                severity="info",
                title="Zero contractions in longer prose",
                detail="Formal prose without contractions is slightly more common in LLM output and official notices.",
                score_impact=10.0,
                source_module="ai_authorship",
            )
        )

    # 4. Very clean punctuation/capitalization with balanced length
    paragraphs = [p.strip() for p in re.split(r"\n{2,}", text) if p.strip()]
    if len(paragraphs) >= 3:
        p_lens = [float(len(_word_tokens(p))) for p in paragraphs]
        p_cv = _std_dev(p_lens) / max(1.0, sum(p_lens) / len(p_lens))
        if p_cv < 0.25 and all(l >= 12 for l in p_lens):
            score += 8.0
            signals.append(
                Finding(
                    category="authorship",
                    severity="info",
                    title="Highly symmetrical paragraph lengths",
                    detail="Paragraph word counts are unusually uniform across the message.",
                    evidence=f"paragraph CV={p_cv:.2f}",
                    score_impact=8.0,
                    source_module="ai_authorship",
                )
            )

    score = max(0.0, min(100.0, score))

    # Intentionally wide Uncertain band (38–62) to avoid overconfident false claims
    if score >= 63.0:
        label = "AI-like"
        status = "ok"
        summary = (
            f"Stylometric heuristics suggest AI-assisted or heavily templated prose ({score:.0f}/100). "
            "This is NOT a phishing verdict and is excluded from the phishing risk score."
        )
    elif score <= 37.0:
        label = "Human-like"
        status = "ok"
        summary = (
            f"Stylometric heuristics resemble spontaneous human writing ({score:.0f}/100). "
            "This does NOT guarantee the email is safe — human-written phishing is very common."
        )
    else:
        label = "Uncertain"
        status = "uncertain"
        summary = (
            f"Signals are mixed or inconclusive ({score:.0f}/100). "
            "Heuristic stylometry cannot reliably distinguish AI from formal human writing here."
        )

    return AuthorshipResult(
        status=status,  # type: ignore[arg-type]
        method="heuristic",
        label=label,  # type: ignore[arg-type]
        ai_likelihood_score=round(score, 1),
        summary=summary,
        signals=signals,
        metrics={
            "word_count": float(word_count),
            "sentence_count": float(len(sentences)),
            "avg_sentence_length": round(avg_sent_len, 2),
            "burstiness_cv": round(burstiness_cv, 3),
            "type_token_ratio": round(type_token_ratio, 3),
            "contraction_rate_pct": round(contraction_rate * 100.0, 2),
            "ai_phrase_matches": float(len(ai_phrase_hits)),
        },
    )
