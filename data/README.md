# Public Labeled Datasets for TrustMail

TrustMail does **not** ship fabricated datasets or fake accuracy metrics.
To train the local scikit-learn phishing classifier (`scripts/train_phishing_model.py`),
download one of these publicly available labeled email datasets into this folder:

1. **Kaggle — Phishing Email Dataset** (`Phishing_Email.csv`)
   - Columns typically: `Email Text`, `Email Type` (`Safe Email` / `Phishing Email`).
2. **CEAS_08 / Nazario / Enron / SpamAssassin** (merged CSV mirrors on Kaggle / Zenodo)
   - Columns typically: `subject`, `body`, `label` (`0` = legitimate, `1` = phishing).

Then run:

```bash
python scripts/train_phishing_model.py --dataset data/Phishing_Email.csv
```

The script automatically trains a `TfidfVectorizer + LogisticRegression` pipeline, evaluates it on a stratified 20% held-out test set, and writes:
- `models/phishing_model.joblib`
- `models/metrics.json` (actual precision, recall, F1, accuracy, ROC-AUC, confusion matrix)

The Streamlit dashboard automatically detects and loads both files on startup.
