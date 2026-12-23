"""Trained Scikit-learn phishing email classifier loader.

IMPORTANT:
- Never fabricates predictions or accuracy metrics.
- If no trained model artifact (`models/phishing_model.joblib`) exists yet,
  returns `status="unavailable"` with exact instructions to train on a real
  publicly available labeled dataset via `scripts/train_phishing_model.py`.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from src.models import EmailData, Finding, ModuleResult

DEFAULT_MODEL_PATH = Path("models/phishing_model.joblib")
DEFAULT_METRICS_PATH = Path("models/metrics.json")

_cached_model: Any | None = None
_cached_model_mtime: float | None = None
_cached_metrics: dict[str, Any] | None = None


def load_model_metrics(metrics_path: Path = DEFAULT_METRICS_PATH) -> dict[str, Any] | None:
    """Load real saved evaluation metrics JSON if present."""
    if not metrics_path.exists():
        return None
    try:
        return json.loads(metrics_path.read_text(encoding="utf-8"))
    except Exception:
        return None


def _load_model(model_path: Path = DEFAULT_MODEL_PATH) -> Any | None:
    global _cached_model, _cached_model_mtime
    if not model_path.exists():
        return None
    try:
        import joblib  # local import so app still runs if joblib isn't installed yet

        mtime = model_path.stat().st_mtime
        if _cached_model is not None and _cached_model_mtime == mtime:
            return _cached_model
        _cached_model = joblib.load(model_path)
        _cached_model_mtime = mtime
        return _cached_model
    except Exception:
        return None


def classify_email_ml(
    email_data: EmailData,
    model_path: Path = DEFAULT_MODEL_PATH,
    metrics_path: Path = DEFAULT_METRICS_PATH,
) -> ModuleResult:
    """Classify an email using the locally trained scikit-learn model if available."""
    text = email_data.combined_text
    metrics = load_model_metrics(metrics_path)

    model = _load_model(model_path)
    if model is None:
        return ModuleResult(
            module_name="ml_classifier",
            display_name="ML Phishing Classifier",
            status="unavailable",
            method="trained_ml",
            risk_score=None,
            confidence=None,
            label="Model Not Trained Yet",
            summary=(
                "No trained model found at `models/phishing_model.joblib`. "
                "TrustMail never fabricates ML predictions or accuracy metrics. "
                "Run `python scripts/train_phishing_model.py --dataset <labeled_dataset.csv>` "
                "to train on a real public dataset (e.g. CEAS_08, SpamAssassin, Nazario, Enron)."
            ),
            metadata={"model_path": str(model_path), "metrics": None},
        )

    if not text.strip():
        return ModuleResult(
            module_name="ml_classifier",
            display_name="ML Phishing Classifier",
            status="unavailable",
            method="trained_ml",
            risk_score=None,
            confidence=None,
            label="No Text Available",
            summary="No email subject or body text was provided for ML classification.",
            metadata={"metrics": metrics},
        )

    try:
        if hasattr(model, "predict_proba"):
            proba = model.predict_proba([text])[0]
            classes = list(getattr(model, "classes_", [0, 1]))
            if 1 in classes:
                phish_idx = classes.index(1)
            else:
                phish_idx = len(classes) - 1
            phish_prob = float(proba[phish_idx])
        else:
            pred = int(model.predict([text])[0])
            phish_prob = 1.0 if pred == 1 else 0.0

        risk_score = round(phish_prob * 100.0, 1)
        label = "Phishing" if phish_prob >= 0.5 else "Legitimate"
        confidence = round(max(phish_prob, 1.0 - phish_prob), 3)

        findings: list[Finding] = []
        if phish_prob >= 0.75:
            severity = "high"
        elif phish_prob >= 0.5:
            severity = "medium"
        else:
            severity = "info"

        dataset_note = ""
        if metrics and metrics.get("dataset_name"):
            dataset_note = f" (trained on `{metrics['dataset_name']}`)"

        findings.append(
            Finding(
                category="ml_classification",
                severity=severity,  # type: ignore[arg-type]
                title=f"Trained ML model predicted: {label} ({risk_score:.1f}%)",
                detail=(
                    f"Local scikit-learn classifier estimated phishing probability of "
                    f"{risk_score:.1f}%{dataset_note}."
                ),
                evidence=f"P(phishing) = {phish_prob:.3f}",
                score_impact=round(risk_score * 0.3, 1),
                source_module="ml_classifier",
            )
        )

        return ModuleResult(
            module_name="ml_classifier",
            display_name="ML Phishing Classifier",
            status="ok",
            method="trained_ml",
            risk_score=risk_score,
            confidence=confidence,
            label=label,
            summary=(
                f"Trained scikit-learn model classified this email as **{label}** "
                f"with {risk_score:.1f}% phishing probability{dataset_note}."
            ),
            findings=findings,
            metadata={"phishing_probability": phish_prob, "metrics": metrics},
        )
    except Exception as exc:
        return ModuleResult(
            module_name="ml_classifier",
            display_name="ML Phishing Classifier",
            status="error",
            method="trained_ml",
            risk_score=None,
            confidence=None,
            label="Inference Error",
            summary=f"Trained model failed during inference: {exc}",
            metadata={"metrics": metrics},
        )
