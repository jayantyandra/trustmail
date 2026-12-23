"""Weighted phishing risk aggregation engine.

STRICT SEPARATION RULE:
- AI authorship estimation (`AuthorshipResult`) is NEVER passed into this module
  and NEVER affects the phishing risk score or risk level.
- Unavailable modules are excluded from the denominator so missing optional data
  (e.g., no attachments or no trained ML model yet) does not artificially inflate
  or suppress the score.
"""

from __future__ import annotations

from src.models import ModuleResult, RiskAssessment, RiskLevel

# Relative weights across security modules (only active modules participate)
_MODULE_WEIGHTS: dict[str, float] = {
    "ml_classifier": 0.30,
    "nlp_analyzer": 0.25,
    "sender_analyzer": 0.20,
    "url_analyzer": 0.20,
    "document_analyzer": 0.15,
    "vision_analyzer": 0.12,
}


def compute_risk_assessment(modules: dict[str, ModuleResult]) -> RiskAssessment:
    """Combine available phishing-security module scores into a 0–100 risk score."""
    active_modules: list[str] = []
    unavailable_modules: list[str] = []
    contributions: dict[str, float] = {}

    weighted_sum = 0.0
    total_weight = 0.0
    max_single_score = 0.0

    for name, weight in _MODULE_WEIGHTS.items():
        res = modules.get(name)
        if res is None or res.status != "ok" or res.risk_score is None:
            if res is not None:
                unavailable_modules.append(res.display_name)
            continue

        # Treat "no URLs found" cleanly so it contributes mildly rather than diluting a severe sender attack
        effective_weight = weight
        if name == "url_analyzer" and res.metadata.get("url_count", 0) == 0:
            effective_weight = 0.05

        active_modules.append(res.display_name)
        weighted_sum += res.risk_score * effective_weight
        total_weight += effective_weight
        max_single_score = max(max_single_score, res.risk_score)
        contributions[name] = round(res.risk_score, 1)

    if total_weight <= 0:
        return RiskAssessment(
            risk_score=0.0,
            risk_level="Low Risk",
            summary="No phishing security modules had sufficient input data to compute a risk score.",
            active_modules=active_modules,
            unavailable_modules=unavailable_modules,
            module_contributions=contributions,
        )

    base_score = weighted_sum / total_weight

    # Escalation safeguard: if any single security module detects severe danger (>= 75),
    # avoid letting low scores elsewhere completely mask a critical indicator.
    if max_single_score >= 80:
        final_score = max(base_score, max_single_score * 0.78)
    elif max_single_score >= 65:
        final_score = max(base_score, max_single_score * 0.68)
    else:
        final_score = base_score

    final_score = round(max(0.0, min(100.0, final_score)), 1)

    if final_score >= 60.0:
        level: RiskLevel = "High Risk"
        summary = (
            "Multiple or severe phishing indicators were detected. Treat this email as unsafe "
            "until independently verified through a trusted channel."
        )
    elif final_score >= 30.0:
        level = "Suspicious"
        summary = (
            "One or more moderate phishing indicators were found. Proceed cautiously and verify "
            "the sender, links, and requests before acting."
        )
    else:
        level = "Low Risk"
        summary = (
            "Few or no phishing indicators were detected by the active modules. "
            "Always remain cautious with unexpected requests."
        )

    return RiskAssessment(
        risk_score=final_score,
        risk_level=level,
        summary=summary,
        active_modules=active_modules,
        unavailable_modules=unavailable_modules,
        module_contributions=contributions,
    )
