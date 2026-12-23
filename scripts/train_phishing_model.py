"""Train a local scikit-learn phishing classifier on a real labeled CSV dataset.

Supports common public datasets such as:
- CEAS_08.csv / Phishing_Email.csv / Nazario.csv / SpamAssassin.csv / Enron.csv
- Any CSV with text column(s) (`body`, `text`, `Email Text`, `message`, optional `subject`)
  and binary label column (`label`, `Email Type`, `spam`, `class`).

Saves:
- `models/phishing_model.joblib` (TF-IDF + LogisticRegression Pipeline)
- `models/metrics.json` (actual held-out test set metrics, never fabricated)

Example:
    python scripts/train_phishing_model.py --dataset data/Phishing_Email.csv
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

_TEXT_CANDIDATES = ["text", "body", "Email Text", "message", "content", "email"]
_SUBJECT_CANDIDATES = ["subject", "Subject"]
_LABEL_CANDIDATES = ["label", "Email Type", "spam", "class", "target", "is_phishing"]


def _detect_column(columns: list[str], candidates: list[str]) -> str | None:
    lower_map = {c.lower().strip(): c for c in columns}
    for cand in candidates:
        if cand in columns:
            return cand
        if cand.lower() in lower_map:
            return lower_map[cand.lower()]
    return None


def _normalize_label(series: pd.Series) -> pd.Series:
    def map_val(val: object) -> int:
        if pd.isna(val):
            return -1
        s = str(val).strip().lower()
        if s in {"1", "phishing", "phishing email", "spam", "malicious", "true", "yes"}:
            return 1
        if s in {"0", "legitimate", "safe email", "ham", "benign", "false", "no"}:
            return 0
        try:
            num = int(float(s))
            return 1 if num == 1 else (0 if num == 0 else -1)
        except ValueError:
            return -1

    return series.map(map_val)


def train(
    dataset_path: Path,
    model_out: Path,
    metrics_out: Path,
    text_col: str | None = None,
    subject_col: str | None = None,
    label_col: str | None = None,
    test_size: float = 0.2,
    random_state: int = 42,
) -> dict:
    if not dataset_path.exists():
        raise FileNotFoundError(f"Dataset file not found: {dataset_path}")

    df = pd.read_csv(dataset_path)
    cols = list(df.columns)

    text_col = text_col or _detect_column(cols, _TEXT_CANDIDATES)
    subject_col = subject_col or _detect_column(cols, _SUBJECT_CANDIDATES)
    label_col = label_col or _detect_column(cols, _LABEL_CANDIDATES)

    if not text_col or not label_col:
        raise ValueError(
            f"Could not auto-detect text/label columns from {cols}. "
            "Pass --text-col and --label-col explicitly."
        )

    body = df[text_col].fillna("").astype(str)
    if subject_col and subject_col in df.columns:
        texts = df[subject_col].fillna("").astype(str).str.strip() + "\n\n" + body.str.strip()
    else:
        texts = body.str.strip()

    labels = _normalize_label(df[label_col])
    valid_mask = (texts.str.len() > 0) & (labels.isin([0, 1]))
    texts = texts[valid_mask].reset_index(drop=True)
    labels = labels[valid_mask].reset_index(drop=True)

    if len(texts) < 50:
        raise ValueError(f"Dataset only has {len(texts)} valid labeled rows (need at least 50).")
    if labels.nunique() < 2:
        raise ValueError("Dataset must contain both legitimate (0) and phishing (1) classes.")

    X_train, X_test, y_train, y_test = train_test_split(
        texts, labels, test_size=test_size, random_state=random_state, stratify=labels
    )

    pipeline = Pipeline(
        [
            (
                "tfidf",
                TfidfVectorizer(
                    ngram_range=(1, 2),
                    max_features=25000,
                    sublinear_tf=True,
                    strip_accents="unicode",
                    min_df=2,
                ),
            ),
            (
                "clf",
                LogisticRegression(
                    max_iter=1000,
                    class_weight="balanced",
                    C=2.0,
                    random_state=random_state,
                ),
            ),
        ]
    )

    pipeline.fit(X_train, y_train)
    y_pred = pipeline.predict(X_test)
    y_proba = pipeline.predict_proba(X_test)[:, 1]

    cm = confusion_matrix(y_test, y_pred).tolist()
    metrics = {
        "dataset_name": dataset_path.name,
        "trained_at_utc": datetime.now(timezone.utc).isoformat(),
        "model_type": "TfidfVectorizer(1-2gram, 25k) + LogisticRegression(balanced)",
        "total_samples": int(len(texts)),
        "train_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
        "class_distribution": {
            "legitimate_0": int((labels == 0).sum()),
            "phishing_1": int((labels == 1).sum()),
        },
        "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
        "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_test, y_proba)), 4),
        "confusion_matrix": cm,
        "classification_report": classification_report(y_test, y_pred, target_names=["Legitimate", "Phishing"]),
    }

    model_out.parent.mkdir(parents=True, exist_ok=True)
    metrics_out.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(pipeline, model_out)
    metrics_out.write_text(json.dumps(metrics, indent=2), encoding="utf-8")

    return metrics


def main() -> None:
    parser = argparse.ArgumentParser(description="Train TrustMail phishing classifier.")
    parser.add_argument("--dataset", required=True, type=Path, help="Path to labeled CSV dataset.")
    parser.add_argument("--text-col", default=None, help="Column containing email text/body.")
    parser.add_argument("--subject-col", default=None, help="Optional column containing email subject.")
    parser.add_argument("--label-col", default=None, help="Column containing binary label.")
    parser.add_argument("--model-out", default=Path("models/phishing_model.joblib"), type=Path)
    parser.add_argument("--metrics-out", default=Path("models/metrics.json"), type=Path)
    parser.add_argument("--test-size", default=0.2, type=float)
    args = parser.parse_args()

    metrics = train(
        dataset_path=args.dataset,
        model_out=args.model_out,
        metrics_out=args.metrics_out,
        text_col=args.text_col,
        subject_col=args.subject_col,
        label_col=args.label_col,
        test_size=args.test_size,
    )
    print(f"Model saved to: {args.model_out}")
    print(f"Metrics saved to: {args.metrics_out}")
    print(f"Accuracy:  {metrics['accuracy']:.4f}")
    print(f"Precision: {metrics['precision']:.4f}")
    print(f"Recall:    {metrics['recall']:.4f}")
    print(f"F1 Score:  {metrics['f1_score']:.4f}")
    print(f"ROC AUC:   {metrics['roc_auc']:.4f}")


if __name__ == "__main__":
    main()
