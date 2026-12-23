# 🛡️ TrustMail

**Every Email Verified. Every Threat Explained.**

Multimodal, explainable detection of AI-generated phishing emails — built for the **JNTU Kakinada Hackathon**.

TrustMail analyzes emails locally across multiple security layers while keeping **phishing intent** and **AI authorship estimation** strictly separate — an email is **never** flagged as phishing solely because it looks AI-generated.

---

## Core Features

| Module | What It Does | Analysis Type |
| --- | --- | --- |
| **Email Parser** (`src/email_parser.py`) | Parses copy-pasted text (raw headers or plain body) and `.eml` files; extracts sender, Reply-To, subject, body, URLs, and attachments safely in memory. | Parser |
| **ML Phishing Classifier** (`src/ml_classifier.py`) | Loads a locally trained Scikit-learn `TfidfVectorizer + LogisticRegression` model and reports **real** held-out test metrics from `models/metrics.json`. Shows `Unavailable` honestly if not trained yet. | Trained ML |
| **NLP Language Analysis** (`src/nlp_analyzer.py`) | Detects urgency, threats, credential/payment requests, secrecy, impersonation, reward lures, and macro-enable lures. | Heuristic |
| **Sender & Auth Analysis** (`src/sender_analyzer.py`) | Detects From/Reply-To mismatches, display-name spoofing, homoglyph/typosquatting domains, and parses SPF/DKIM/DMARC headers with trust caveats. | Heuristic |
| **URL Analysis** (`src/url_analyzer.py`) | Offline inspection for IP hosts, `@`-obfuscation, punycode, suspicious TLDs, shorteners, excessive subdomains, brand impersonation, and sender-domain mismatches. **Never visits URLs.** | Heuristic |
| **AI Authorship Detection** (`src/ai_authorship.py`) | Independently estimates `Human-like`, `AI-like`, or `Uncertain` using stylometric cues (burstiness, sentence variance, formulaic phrasing, contractions, paragraph symmetry). **Excluded from phishing risk.** | Heuristic |
| **Document Analysis** (`src/document_analyzer.py`) | Static extraction of text & URLs from PDF (`PyMuPDF`) and DOCX (`python-docx`), plus `vbaProject.bin`/OLE/JS action detection. **Never executes files or macros.** | Static Analysis |
| **Vision, OCR & QR** (`src/vision_analyzer.py`) | OpenCV QR decoding (**never opens destinations**), optional Tesseract OCR text extraction, and optional local reference-logo comparison (`data/reference_logos/`). | Static Analysis |
| **Risk & Explainability** (`src/risk_engine.py`, `src/explainability.py`) | Combines active security modules into `Low Risk` / `Suspicious` / `High Risk` (0–100), generates ranked explanations, XSS-safe `<mark>` highlights, and actionable safety recommendations. | Engine |

---

## Security & Privacy Design

- **100% local processing:** No paid APIs and no email content sent to external services.
- **No active probing:** Suspicious URLs and decoded QR destinations are never visited.
- **Untrusted input handling:** All email body text is HTML-escaped via `html.escape()` before rendering highlights.
- **No macro execution:** Office attachments and PDFs are inspected statically with zip-expansion and file-size guards.
- **No fabricated claims:** Model predictions and accuracy metrics appear **only** after training on a real labeled CSV dataset.

---

## Quick Start in VS Code

### 1. Create a virtual environment & install dependencies

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

*(Optional for OCR)* Install the system [Tesseract OCR](https://github.com/UB-Mannheim/tesseract/wiki) binary and ensure it is on `PATH`. Without Tesseract, QR decoding and all other modules still work and OCR cleanly reports `Unavailable`.

### 2. (Optional) Train the ML phishing classifier on a real dataset

Place a publicly available labeled CSV dataset (e.g., `Phishing_Email.csv` or CEAS_08/SpamAssassin/Nazario/Enron CSV) in `data/` and run:

```powershell
python scripts/train_phishing_model.py --dataset data/Phishing_Email.csv
```

This creates:
- `models/phishing_model.joblib`
- `models/metrics.json` (actual test accuracy, precision, recall, F1, ROC-AUC, confusion matrix)

### 3. Run the Streamlit dashboard

```powershell
streamlit run app.py
```

Open the local URL printed by Streamlit (typically `http://localhost:8501`).

### 4. Run automated tests

```powershell
pytest -v
```

---

## Optional: Connect Gmail & Microsoft Outlook (Read-Only OAuth 2.0)

TrustMail includes strictly read-only mailbox connectors under the **📬 Connected Mailboxes** tab:
- **Gmail API:** `https://www.googleapis.com/auth/gmail.readonly` only (never send/modify/delete).
- **Microsoft Graph API:** `Mail.Read` delegated permission only (never send/readwrite/delete).
- Tokens stay in memory (`st.session_state`) for the active session and are never logged or committed.

### 1. Copy environment template

```powershell
Copy-Item .env.example .env
```

### 2. Google Cloud Setup (Gmail)

1. Open [Google Cloud Console](https://console.cloud.google.com/) and create or select a project.
2. Go to **APIs & Services → Library**, search for **Gmail API**, and click **Enable**.
3. Go to **APIs & Services → OAuth consent screen**:
   - Choose **External** (for personal Gmail) or **Internal** (for Google Workspace).
   - Add the **read-only** scope: `https://www.googleapis.com/auth/gmail.readonly`.
   - Under **Test users**, add your own Gmail address while in Testing mode.
4. Go to **APIs & Services → Credentials → Create Credentials → OAuth client ID**:
   - Application type: **Desktop app**.
   - Download the JSON file and save it locally as `credentials/gmail_credentials.json` (this path is gitignored).
5. In `.env`, confirm:
   ```env
   GMAIL_CLIENT_SECRETS_FILE=credentials/gmail_credentials.json
   ```
   *(Alternatively, set `GMAIL_CLIENT_ID` and `GMAIL_CLIENT_SECRET` directly in `.env`.)*

### 3. Microsoft Entra ID Setup (Outlook)

1. Open [Microsoft Entra admin center](https://entra.microsoft.com/) (or Azure Portal) → **Identity → Applications → App registrations → New registration**.
2. Name: `TrustMail Local`.
3. Supported account types: choose **Accounts in any organizational directory and personal Microsoft accounts** (matches `OUTLOOK_TENANT_ID=common`).
4. Under **Redirect URI**, select **Public client/native (mobile & desktop)** and add `http://localhost`.
5. After creating the app, copy the **Application (client) ID**.
6. Go to **API permissions → Add a permission → Microsoft Graph → Delegated permissions** and select **`Mail.Read`** ONLY.
7. Go to **Authentication → Advanced settings** and ensure **Allow public client flows** is set to **Yes**.
8. In `.env`, set:
   ```env
   OUTLOOK_CLIENT_ID=your-application-client-id
   OUTLOOK_TENANT_ID=common
   ```

### 4. Reinstall dependencies & run

```powershell
pip install -r requirements.txt
streamlit run app.py
```

Open **📬 Connected Mailboxes**, click **Connect Gmail** or **Connect Outlook**, select a recent email, and click **Analyze with TrustMail**.

> **Note:** Live OAuth flows require your own Google Cloud / Microsoft Entra app credentials and have **not** been tested with real OAuth credentials in this automated session.

---

## Safe Demo Samples

Load any sample straight from the **🧪 Load Demo Sample** tab in the UI:
- `samples/legit_team_update.eml` — Legitimate casual workplace email (`Low Risk`, `Human-like`)
- `samples/human_phish_urgent.eml` — Urgent credential-harvesting phishing (`High Risk`)
- `samples/ai_style_phish_sample.eml` — Polished AI-style phishing (`Suspicious`/`High Risk`, `AI-like`)
- `samples/ai_style_legit_newsletter.eml` — Polished AI-assisted **legitimate** email (`Low Risk`, `AI-like`)
- `samples/pasted_suspicious_sample.txt` — BEC gift-card / secrecy lure

All samples use safe/defanged domains (`.example`, `hxxps://`).

---

## Project Structure

```text
app.py                         # Streamlit cybersecurity dashboard
requirements.txt               # Python dependencies
PROJECT_STATUS.md              # Phase-by-phase development log
scripts/
  train_phishing_model.py      # Trains TF-IDF + LogisticRegression on real labeled CSV
src/
  models.py                    # Shared typed dataclasses
  email_parser.py              # Safe .eml and pasted-email parser
  url_analyzer.py              # Offline URL heuristic analyzer
  sender_analyzer.py           # Sender spoofing & SPF/DKIM/DMARC header checks
  nlp_analyzer.py              # Heuristic social-engineering NLP detector
  ml_classifier.py             # Trained scikit-learn model loader (honest fallback)
  ai_authorship.py             # Independent stylometric AI authorship estimator
  document_analyzer.py         # Static PDF/DOCX extractor & macro indicator check
  vision_analyzer.py           # OpenCV QR decoding, optional OCR & logo check
  risk_engine.py               # Phishing risk aggregator (excludes AI authorship)
  explainability.py            # Ranked findings, XSS-safe highlights & recommendations
  pipeline.py                  # End-to-end multimodal orchestrator
  ui_styles.py                 # Dark cybersecurity theme CSS
data/                          # Local dataset & optional reference logos docs
models/                        # Saved trained model & real metrics JSON (gitignored)
samples/                       # Safe defanged demo emails
tests/                         # Pytest unit & end-to-end smoke tests
```
