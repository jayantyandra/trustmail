# Safe Demonstration Samples

All samples in this folder use RFC 2606 safe/defanged domains (`.example`, `.xyz`, `.top`, `.click` placeholders) and `hxxps://` defanged URLs.

- `legit_team_update.eml` — Casual human-written legitimate email (`Low Risk`, `Human-like`).
- `human_phish_urgent.eml` — Classic urgent credential-harvesting phishing email with spoofed sender, Reply-To mismatch, failed SPF/DKIM/DMARC, and suspicious URL (`High Risk`).
- `ai_style_phish_sample.eml` — Polished AI-style phishing simulation demonstrating high phishing risk + AI-like writing style.
- `ai_style_legit_newsletter.eml` — Polished AI-assisted **legitimate** email demonstrating that AI-like writing does **NOT** trigger a high phishing risk score!
- `pasted_suspicious_sample.txt` — Classic BEC / gift-card secrecy lure without headers.
