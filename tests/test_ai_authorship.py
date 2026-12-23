"""Unit tests for independent AI authorship detection."""

from src.ai_authorship import estimate_ai_authorship
from src.email_parser import parse_pasted_email


def test_short_text_returns_uncertain() -> None:
    res = estimate_ai_authorship(parse_pasted_email("Hey, can we meet at 3pm today? Thanks!"))
    assert res.label == "Uncertain"
    assert res.ai_likelihood_score is None


def test_polished_formulaic_text_scores_ai_like() -> None:
    text = (
        "I hope this email finds you well. Kindly be advised that our team is conducting a routine review "
        "to ensure uninterrupted access for all participants during the upcoming semester.\n\n"
        "Furthermore, it is important to note that all schedules have been updated for your convenience. "
        "In order to ensure seamless coordination, please review the notice board at your earliest convenience.\n\n"
        "Moreover, we appreciate your prompt attention and cooperation. Should you have any questions, "
        "please do not hesitate to contact our office. Thank you for your understanding and cooperation."
    )
    res = estimate_ai_authorship(parse_pasted_email(text))
    assert res.label == "AI-like"
    assert res.ai_likelihood_score is not None and res.ai_likelihood_score >= 63.0


def test_casual_human_text_scores_human_like() -> None:
    text = (
        "Hey team! Quick update on tomorrow's demo. I'm still fixing that weird CSS bug, so don't panic "
        "if the header looks off right now. Can't believe it took us three hours to spot a missing quote, haha! "
        "Anyway, I'll push the fix tonight. Grab coffee before standup if you're free, btw we're meeting in "
        "room 302 instead of the main hall. Didn't see anyone else mention it yet, so fyi! Thx everyone!"
    )
    res = estimate_ai_authorship(parse_pasted_email(text))
    assert res.label == "Human-like"
    assert res.ai_likelihood_score is not None and res.ai_likelihood_score <= 37.0
