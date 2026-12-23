"""TrustMail — Every Email Verified. Every Threat Explained.

Run locally:
    streamlit run app.py
"""

from __future__ import annotations

import html
from pathlib import Path

import streamlit as st

from src.explainability import highlight_text_safe_html
from src.integrations import MailAuthError, MailFetchError, MailMessageSummary
from src.integrations.gmail_client import (
    authenticate_gmail,
    fetch_gmail_email,
    get_gmail_config_status,
    list_recent_gmail_messages,
)
from src.integrations.outlook_client import (
    authenticate_outlook,
    fetch_outlook_email,
    get_outlook_config_status,
    list_recent_outlook_messages,
)
from src.ml_classifier import load_model_metrics
from src.models import AnalysisReport, AttachmentData, ModuleResult
from src.pipeline import analyze_eml, analyze_pasted, run_analysis
from src.ui_styles import CUSTOM_CSS

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass

SAMPLES_DIR = Path("samples")

st.set_page_config(
    page_title="TrustMail — Every Email Verified. Every Threat Explained.",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(CUSTOM_CSS, unsafe_allow_html=True)


def _method_badge_html(method: str, status: str) -> str:
    if status == "unavailable":
        return '<span class="pg-badge pg-badge-unavail">Unavailable</span>'
    if status == "error":
        return '<span class="pg-badge pg-badge-high">Error</span>'
    if method == "trained_ml":
        return '<span class="pg-badge pg-badge-ml">Trained ML</span>'
    if method == "static_analysis":
        return '<span class="pg-badge pg-badge-static">Static Analysis</span>'
    return '<span class="pg-badge pg-badge-heuristic">Heuristic</span>'


def _severity_badge_html(severity: str) -> str:
    sev = severity.lower()
    if sev in {"critical", "high"}:
        return f'<span class="pg-badge pg-badge-high">{html.escape(sev)}</span>'
    if sev == "medium":
        return '<span class="pg-badge pg-badge-med">medium</span>'
    return f'<span class="pg-badge pg-badge-low">{html.escape(sev)}</span>'


def _load_sample_files() -> list[Path]:
    if not SAMPLES_DIR.exists():
        return []
    return sorted(
        p for p in SAMPLES_DIR.iterdir()
        if p.is_file() and p.suffix.lower() in {".eml", ".txt"}
    )


def _uploaded_to_attachments(uploaded_files) -> list[AttachmentData]:
    attachments: list[AttachmentData] = []
    for f in uploaded_files or []:
        data = f.getvalue()
        attachments.append(
            AttachmentData(
                filename=f.name,
                content_type=f.type or "application/octet-stream",
                size_bytes=len(data),
                payload=data,
            )
        )
    return attachments


def _render_module_card(mod: ModuleResult) -> None:
    badge = _method_badge_html(mod.method, mod.status)
    score_str = f"{mod.risk_score:.1f} / 100" if mod.risk_score is not None else "N/A"
    conf_str = f" · Confidence: {mod.confidence * 100:.0f}%" if mod.confidence is not None else ""

    if mod.status == "unavailable":
        border_cls = "pg-card-uncertain"
    elif (mod.risk_score or 0) >= 60:
        border_cls = "pg-card-high"
    elif (mod.risk_score or 0) >= 25:
        border_cls = "pg-card-suspicious"
    else:
        border_cls = "pg-card-low"

    st.markdown(
        f"""
        <div class="pg-card {border_cls}">
            <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:6px;">
                <span class="pg-card-label">{html.escape(mod.display_name)}</span>
                <span>{badge}</span>
            </div>
            <div style="font-size:1.18rem; font-weight:700; color:#f8fafc; margin-top:4px;">
                {html.escape(mod.label or mod.status.title())}
                <span style="font-size:0.88rem; color:#94a3b8; font-weight:500;"> — Risk: {score_str}{conf_str}</span>
            </div>
            <div class="pg-card-sub" style="margin-top:4px;">{html.escape(mod.summary)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    with st.expander(f"Details: {mod.display_name} ({len(mod.findings)} finding(s))", expanded=False):
        if mod.findings:
            for f in mod.findings:
                ev_html = (
                    f'<div class="pg-finding-evidence">{html.escape(f.evidence)}</div>'
                    if f.evidence
                    else ""
                )
                st.markdown(
                    f"""
                    <div class="pg-finding">
                        <div class="pg-finding-title">{_severity_badge_html(f.severity)} {html.escape(f.title)}</div>
                        <div class="pg-finding-detail">{html.escape(f.detail)}</div>
                        {ev_html}
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
        else:
            st.caption("No specific warnings recorded by this module.")

        # Module-specific extras (URLs, QR payloads, OCR, extracted doc text)
        if mod.module_name == "url_analyzer" and mod.metadata.get("analyzed_urls"):
            st.markdown("**Extracted URLs (never visited):**")
            st.dataframe(mod.metadata["analyzed_urls"], use_container_width=True, hide_index=True)

        if mod.module_name == "vision_analyzer":
            qr_payloads = mod.metadata.get("qr_payloads") or []
            if qr_payloads:
                st.markdown("**Decoded QR Code Payloads (not opened):**")
                for payload in qr_payloads:
                    st.code(payload, language=None)
            ocr_texts = mod.metadata.get("ocr_texts") or {}
            for fname, ocr_text in ocr_texts.items():
                st.markdown(f"**OCR Text (`{fname}`):**")
                st.text(ocr_text)

        if mod.module_name == "document_analyzer":
            doc_texts = mod.metadata.get("extracted_texts") or {}
            for fname, txt in doc_texts.items():
                st.markdown(f"**Extracted Text Preview (`{fname}`):**")
                st.text(txt[:1500])


def _render_report(report: AnalysisReport) -> None:
    st.markdown("---")
    st.markdown("### Analysis Verdict")

    # Separate top cards: Phishing Risk vs AI Authorship
    col_risk, col_ai = st.columns(2)

    risk = report.risk
    if risk.risk_level == "High Risk":
        risk_cls = "pg-card-high"
        risk_color = "#f87171"
    elif risk.risk_level == "Suspicious":
        risk_cls = "pg-card-suspicious"
        risk_color = "#fbbf24"
    else:
        risk_cls = "pg-card-low"
        risk_color = "#4ade80"

    with col_risk:
        st.markdown(
            f"""
            <div class="pg-card {risk_cls}">
                <div class="pg-card-label">Phishing Risk Assessment (Independent of AI Authorship)</div>
                <div class="pg-card-value" style="color:{risk_color};">{html.escape(risk.risk_level)} · {risk.risk_score:.1f}/100</div>
                <div class="pg-card-sub">{html.escape(risk.summary)}</div>
                <div style="margin-top:8px; font-size:0.78rem; color:#94a3b8;">
                    Active modules: {len(risk.active_modules)} &nbsp;|&nbsp; Unavailable/skipped: {len(risk.unavailable_modules)}
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        st.progress(min(1.0, max(0.0, risk.risk_score / 100.0)))

    auth = report.authorship
    if auth.label == "AI-like":
        ai_cls = "pg-card-ai"
        ai_color = "#c084fc"
    elif auth.label == "Human-like":
        ai_cls = "pg-card-human"
        ai_color = "#38bdf8"
    else:
        ai_cls = "pg-card-uncertain"
        ai_color = "#cbd5e1"

    ai_score_text = f"{auth.ai_likelihood_score:.0f}/100" if auth.ai_likelihood_score is not None else "Inconclusive"
    with col_ai:
        st.markdown(
            f"""
            <div class="pg-card {ai_cls}">
                <div style="display:flex; justify-content:space-between; align-items:center;">
                    <span class="pg-card-label">AI Authorship Estimate (Informational Only)</span>
                    {_method_badge_html(auth.method, "ok" if auth.status != "unavailable" else "unavailable")}
                </div>
                <div class="pg-card-value" style="color:{ai_color};">{html.escape(auth.label)} · {ai_score_text}</div>
                <div class="pg-card-sub">{html.escape(auth.summary)}</div>
                <div style="margin-top:8px; font-size:0.77rem; color:#94a3b8;">
                    ⚠️ {html.escape(auth.caveat)}
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        if auth.ai_likelihood_score is not None:
            st.progress(min(1.0, max(0.0, auth.ai_likelihood_score / 100.0)))

    # Parse warnings (if any)
    if report.email.parse_warnings:
        for w in report.email.parse_warnings:
            st.warning(w)

    # Metadata strip
    with st.expander("Extracted Email Metadata & Attachments", expanded=False):
        m1, m2 = st.columns(2)
        with m1:
            st.markdown(f"**From:** `{report.email.sender_raw or 'Not provided'}`")
            st.markdown(f"**Reply-To:** `{report.email.reply_to_raw or 'Not provided'}`")
            st.markdown(f"**Subject:** `{report.email.subject or 'Not provided'}`")
        with m2:
            st.markdown(f"**Date:** `{report.email.date or 'Not provided'}`")
            st.markdown(f"**Extracted URLs:** `{len(report.email.urls)}`")
            st.markdown(f"**Attachments:** `{len(report.email.attachments)}`")
            if report.email.attachments:
                for att in report.email.attachments:
                    st.caption(f"• {att.filename} ({att.content_type}, {att.size_bytes:,} bytes)")

    # Main tabs for deep inspection
    tab_explain, tab_modules, tab_ai, tab_recs = st.tabs(
        ["🔍 Threat Explanation & Highlights", "🧩 Detection Modules", "🤖 AI Authorship Signals", "✅ Safety Recommendations"]
    )

    with tab_explain:
        col_left, col_right = st.columns([1.15, 1])
        with col_left:
            st.markdown("#### Highlighted Email Content (XSS-Safe View)")
            safe_html = highlight_text_safe_html(
                report.email.body_text or "(Empty email body)",
                report.highlighted_spans,
            )
            st.markdown(f'<div class="pg-email-box">{safe_html}</div>', unsafe_allow_html=True)
        with col_right:
            st.markdown(f"#### Ranked Findings ({len(report.explanations)})")
            if not report.explanations:
                st.info("No security warnings were triggered by the active modules.")
            else:
                for f in report.explanations[:18]:
                    ev_html = (
                        f'<div class="pg-finding-evidence">{html.escape(f.evidence)}</div>'
                        if f.evidence
                        else ""
                    )
                    st.markdown(
                        f"""
                        <div class="pg-finding">
                            <div class="pg-finding-title">{_severity_badge_html(f.severity)} {html.escape(f.title)}</div>
                            <div class="pg-finding-detail">{html.escape(f.detail)}</div>
                            {ev_html}
                        </div>
                        """,
                        unsafe_allow_html=True,
                    )

    with tab_modules:
        st.markdown("#### Individual Detection Module Results")
        order = [
            "ml_classifier",
            "nlp_analyzer",
            "sender_analyzer",
            "url_analyzer",
            "document_analyzer",
            "vision_analyzer",
        ]
        mc1, mc2 = st.columns(2)
        for idx, key in enumerate(order):
            mod = report.modules.get(key)
            if mod is None:
                continue
            target_col = mc1 if idx % 2 == 0 else mc2
            with target_col:
                _render_module_card(mod)

    with tab_ai:
        st.markdown("#### Independent Stylometric Authorship Signals")
        st.caption(
            "Heuristic stylometry evaluates surface patterns like burstiness, contraction rate, and "
            "formulaic phrasing. It does NOT affect phishing risk and can be uncertain on short or formal text."
        )
        if auth.metrics:
            metric_cols = st.columns(min(4, len(auth.metrics)))
            for i, (k, v) in enumerate(list(auth.metrics.items())[:8]):
                metric_cols[i % len(metric_cols)].metric(k.replace("_", " ").title(), str(v))
        if auth.signals:
            for sig in auth.signals:
                ev_html = (
                    f'<div class="pg-finding-evidence">{html.escape(sig.evidence)}</div>'
                    if sig.evidence
                    else ""
                )
                st.markdown(
                    f"""
                    <div class="pg-finding">
                        <div class="pg-finding-title">{html.escape(sig.title)}</div>
                        <div class="pg-finding-detail">{html.escape(sig.detail)}</div>
                        {ev_html}
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
        else:
            st.info("No strong stylometric signals stood out.")

    with tab_recs:
        st.markdown("#### Actionable Safety Recommendations")
        for rec in report.recommendations:
            st.markdown(f"- {rec}")
        st.caption(f"Analyzed locally at {report.analyzed_at_utc}. No email content left your machine.")


def _disconnect_provider(provider: str) -> None:
    """Clear in-memory OAuth tokens and cached message metadata for a provider."""
    if provider == "gmail":
        for key in ("gmail_creds", "gmail_messages", "gmail_error"):
            st.session_state.pop(key, None)
    elif provider == "outlook":
        for key in ("outlook_auth", "outlook_messages", "outlook_error"):
            st.session_state.pop(key, None)


def _render_connected_mailboxes_tab() -> AnalysisReport | None:
    """Render read-only Gmail & Outlook OAuth connection and analysis controls."""
    st.markdown("#### Connect Your Mailbox (Strictly Read-Only)")
    st.caption(
        "TrustMail requests **read-only** permissions only (`gmail.readonly` for Gmail, `Mail.Read` for Outlook). "
        "It never requests permission to send or delete emails, and tokens stay strictly in memory for this session."
    )

    gmail_configured, gmail_cfg_msg = get_gmail_config_status()
    outlook_configured, outlook_cfg_msg = get_outlook_config_status()
    gmail_connected = "gmail_creds" in st.session_state and st.session_state["gmail_creds"] is not None
    outlook_connected = "outlook_auth" in st.session_state and bool(st.session_state["outlook_auth"])

    col_g, col_o = st.columns(2)

    with col_g:
        g_status_badge = (
            '<span class="pg-badge pg-badge-ml">Connected</span>'
            if gmail_connected
            else '<span class="pg-badge pg-badge-unavail">Disconnected</span>'
        )
        st.markdown(
            f"""
            <div class="pg-card {'pg-card-low' if gmail_connected else 'pg-card-uncertain'}">
                <div style="display:flex; justify-content:space-between; align-items:center;">
                    <span class="pg-card-label">Google Gmail (gmail.readonly)</span>
                    {g_status_badge}
                </div>
                <div class="pg-card-sub" style="margin-top:6px;">{html.escape(gmail_cfg_msg)}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        if not gmail_connected:
            if st.button("Connect Gmail", key="btn_connect_gmail", use_container_width=True, disabled=not gmail_configured):
                try:
                    creds = authenticate_gmail()
                    st.session_state["gmail_creds"] = creds
                    st.session_state["gmail_messages"] = list_recent_gmail_messages(creds)
                    st.session_state.pop("gmail_error", None)
                    st.rerun()
                except (MailAuthError, MailFetchError) as exc:
                    st.session_state["gmail_error"] = str(exc)
        else:
            gc1, gc2 = st.columns(2)
            if gc1.button("Refresh Gmail", key="btn_refresh_gmail", use_container_width=True):
                try:
                    st.session_state["gmail_messages"] = list_recent_gmail_messages(st.session_state["gmail_creds"])
                    st.session_state.pop("gmail_error", None)
                except (MailAuthError, MailFetchError) as exc:
                    st.session_state["gmail_error"] = str(exc)
            if gc2.button("Disconnect Gmail", key="btn_disconnect_gmail", use_container_width=True):
                _disconnect_provider("gmail")
                st.rerun()

        if st.session_state.get("gmail_error"):
            st.error(st.session_state["gmail_error"])

    with col_o:
        o_status_badge = (
            '<span class="pg-badge pg-badge-ml">Connected</span>'
            if outlook_connected
            else '<span class="pg-badge pg-badge-unavail">Disconnected</span>'
        )
        outlook_user = ""
        if outlook_connected:
            acct = st.session_state["outlook_auth"].get("account_username", "")
            if acct:
                outlook_user = f" Signed in as: {acct}."
        st.markdown(
            f"""
            <div class="pg-card {'pg-card-low' if outlook_connected else 'pg-card-uncertain'}">
                <div style="display:flex; justify-content:space-between; align-items:center;">
                    <span class="pg-card-label">Microsoft Outlook (Mail.Read)</span>
                    {o_status_badge}
                </div>
                <div class="pg-card-sub" style="margin-top:6px;">{html.escape(outlook_cfg_msg + outlook_user)}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        if not outlook_connected:
            if st.button("Connect Outlook", key="btn_connect_outlook", use_container_width=True, disabled=not outlook_configured):
                try:
                    auth_data = authenticate_outlook()
                    st.session_state["outlook_auth"] = auth_data
                    st.session_state["outlook_messages"] = list_recent_outlook_messages(auth_data["access_token"])
                    st.session_state.pop("outlook_error", None)
                    st.rerun()
                except (MailAuthError, MailFetchError) as exc:
                    st.session_state["outlook_error"] = str(exc)
        else:
            oc1, oc2 = st.columns(2)
            if oc1.button("Refresh Outlook", key="btn_refresh_outlook", use_container_width=True):
                try:
                    st.session_state["outlook_messages"] = list_recent_outlook_messages(
                        st.session_state["outlook_auth"]["access_token"]
                    )
                    st.session_state.pop("outlook_error", None)
                except (MailAuthError, MailFetchError) as exc:
                    st.session_state["outlook_error"] = str(exc)
            if oc2.button("Disconnect Outlook", key="btn_disconnect_outlook", use_container_width=True):
                _disconnect_provider("outlook")
                st.rerun()

        if st.session_state.get("outlook_error"):
            st.error(st.session_state["outlook_error"])

    # Combine recent emails from whichever mailbox(es) are connected
    available_messages: list[MailMessageSummary] = []
    if gmail_connected:
        available_messages.extend(st.session_state.get("gmail_messages") or [])
    if outlook_connected:
        available_messages.extend(st.session_state.get("outlook_messages") or [])

    if not gmail_connected and not outlook_connected:
        st.info(
            "Connect Gmail or Outlook above to browse recent inbox emails. "
            "No credentials configured yet? Copy `.env.example` to `.env` and follow the setup guide in `README.md`."
        )
        return None

    if not available_messages:
        st.info("Connected, but no recent inbox messages were returned.")
        return None

    st.markdown("#### Select a Recent Email")
    options = {
        idx: f"[{m.provider.upper()}] {m.subject} — {m.sender} ({m.date})"
        for idx, m in enumerate(available_messages)
    }
    selected_idx = st.selectbox(
        "Recent Inbox Emails",
        options=list(options.keys()),
        format_func=lambda i: options[i],
        key="selected_mailbox_email_idx",
    )
    selected = available_messages[selected_idx]

    if selected.snippet:
        st.caption(f"Preview: {selected.snippet[:220]}")

    if st.button("Analyze with TrustMail", type="primary", use_container_width=True, key="btn_analyze_mailbox"):
        try:
            with st.spinner(f"Fetching email from {selected.provider.title()} (read-only) and running TrustMail..."):
                if selected.provider == "gmail":
                    email_data = fetch_gmail_email(st.session_state["gmail_creds"], selected.message_id)
                else:
                    email_data = fetch_outlook_email(
                        st.session_state["outlook_auth"]["access_token"], selected.message_id
                    )
                return run_analysis(email_data)
        except (MailAuthError, MailFetchError) as exc:
            st.error(f"Could not fetch or analyze selected email: {exc}")

    return None


def main() -> None:
    st.markdown(
        """
        <div class="pg-hero">
            <h1>🛡️ TrustMail</h1>
            <p>Every Email Verified. Every Threat Explained.</p>
            <span class="pg-privacy-pill">🔒 100% Local Processing · No URL Visiting · No Macro Execution</span>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # Sidebar status panel
    with st.sidebar:
        st.markdown("### TrustMail Status")
        metrics = load_model_metrics()
        if metrics:
            st.success("Trained ML model loaded")
            st.caption(f"Dataset: `{metrics.get('dataset_name', 'unknown')}`")
            st.metric("Test Accuracy", f"{metrics.get('accuracy', 0) * 100:.2f}%")
            st.metric("Test F1 Score", f"{metrics.get('f1_score', 0) * 100:.2f}%")
            st.metric("ROC AUC", f"{metrics.get('roc_auc', 0):.4f}")
        else:
            st.warning("ML classifier: Not trained yet")
            st.caption(
                "Heuristics & static analysis are active. To enable the trained ML model, run:\n\n"
                "`python scripts/train_phishing_model.py --dataset data/<file>.csv`"
            )

        st.markdown("---")
        st.markdown("### Mailbox Connections")
        g_conn = "Connected" if st.session_state.get("gmail_creds") else "Not connected"
        o_conn = "Connected" if st.session_state.get("outlook_auth") else "Not connected"
        st.caption(f"• Gmail: **{g_conn}**\n• Outlook: **{o_conn}**")

        st.markdown("---")
        st.markdown("### Privacy & Safety")
        st.caption(
            "• Uploaded emails and attachments are processed strictly in memory.\n"
            "• URLs and QR destinations are never fetched or opened.\n"
            "• Office macros and PDF JavaScript are never executed.\n"
            "• AI authorship never increases the phishing risk score."
        )

        st.markdown("---")
        st.markdown("### Hackathon Info")
        st.caption("Built for **JNTU Kakinada Hackathon**\n\nProblem: *Detection of AI-Generated Phishing Emails*")

    # Input section
    tab_paste, tab_eml, tab_sample, tab_mailbox = st.tabs(
        ["📋 Copy & Paste Email", "📎 Upload .eml File", "🧪 Load Demo Sample", "📬 Connected Mailboxes"]
    )

    report: AnalysisReport | None = None

    with tab_paste:
        c1, c2, c3 = st.columns(3)
        sender_in = c1.text_input("From (optional)", placeholder="Security Team <alert@example.com>")
        reply_to_in = c2.text_input("Reply-To (optional)", placeholder="support@other.example")
        subject_in = c3.text_input("Subject (optional)", placeholder="Urgent account verification")
        raw_text = st.text_area(
            "Paste email content (plain body or full raw RFC headers + body)",
            height=210,
            placeholder="Paste suspicious or legitimate email text here...",
        )
        extra_paste_files = st.file_uploader(
            "Optional extra attachments to scan (PDF, DOCX, PNG, JPG)",
            type=["pdf", "docx", "docm", "png", "jpg", "jpeg", "webp"],
            accept_multiple_files=True,
            key="paste_attachments",
        )
        if st.button("Analyze Pasted Email", type="primary", use_container_width=True):
            if not raw_text.strip() and not extra_paste_files:
                st.error("Please paste email text or attach a file before analyzing.")
            else:
                report = analyze_pasted(
                    raw_text=raw_text,
                    sender_override=sender_in,
                    reply_to_override=reply_to_in,
                    subject_override=subject_in,
                    extra_attachments=_uploaded_to_attachments(extra_paste_files),
                )

    with tab_eml:
        eml_file = st.file_uploader("Upload an `.eml` email file", type=["eml"])
        extra_eml_files = st.file_uploader(
            "Optional additional attachments (PDF, DOCX, PNG, JPG)",
            type=["pdf", "docx", "docm", "png", "jpg", "jpeg", "webp"],
            accept_multiple_files=True,
            key="eml_extra_attachments",
        )
        if st.button("Analyze .eml File", type="primary", use_container_width=True):
            if eml_file is None:
                st.error("Please upload an `.eml` file first.")
            else:
                report = analyze_eml(
                    raw_bytes=eml_file.getvalue(),
                    extra_attachments=_uploaded_to_attachments(extra_eml_files),
                )

    with tab_sample:
        samples = _load_sample_files()
        if not samples:
            st.info("No demo sample files found in `samples/`.")
        else:
            selected_name = st.selectbox(
                "Choose a safe, defanged demonstration sample",
                options=[p.name for p in samples],
            )
            selected_path = SAMPLES_DIR / selected_name
            preview = selected_path.read_text(encoding="utf-8", errors="replace")
            st.code(preview[:1800], language=None)
            if st.button("Analyze Selected Sample", type="primary", use_container_width=True):
                if selected_path.suffix.lower() == ".eml":
                    report = analyze_eml(selected_path.read_bytes())
                else:
                    report = analyze_pasted(preview)

    with tab_mailbox:
        mailbox_report = _render_connected_mailboxes_tab()
        if mailbox_report is not None:
            report = mailbox_report

    if report is not None:
        st.session_state["last_report"] = report

    active_report: AnalysisReport | None = st.session_state.get("last_report")
    if active_report is not None:
        _render_report(active_report)


if __name__ == "__main__":
    main()
