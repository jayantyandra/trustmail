"""Modern dark-theme cybersecurity CSS styling for TrustMail Streamlit UI."""

CUSTOM_CSS = """
<style>
    /* Base dark cybersecurity surface */
    .stApp {
        background: radial-gradient(circle at top right, #0f1f35 0%, #090e1a 45%, #060911 100%);
        color: #e6edf7;
    }

    header[data-testid="stHeader"] {
        background: transparent;
    }

    /* Hero banner */
    .pg-hero {
        background: linear-gradient(135deg, rgba(16, 36, 62, 0.92), rgba(9, 18, 34, 0.95));
        border: 1px solid rgba(56, 189, 248, 0.28);
        border-radius: 16px;
        padding: 1.4rem 1.7rem;
        margin-bottom: 1.2rem;
        box-shadow: 0 10px 30px rgba(0, 0, 0, 0.35);
    }
    .pg-hero h1 {
        margin: 0;
        font-size: 2.0rem;
        font-weight: 800;
        letter-spacing: -0.02em;
        background: linear-gradient(90deg, #38bdf8, #818cf8, #22d3ee);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
    }
    .pg-hero p {
        margin: 0.35rem 0 0 0;
        color: #9fb3c8;
        font-size: 0.96rem;
    }

    /* Top summary cards */
    .pg-card {
        background: rgba(15, 23, 42, 0.85);
        border: 1px solid rgba(148, 163, 184, 0.2);
        border-radius: 14px;
        padding: 1.15rem 1.25rem;
        margin-bottom: 0.85rem;
        box-shadow: 0 6px 20px rgba(0, 0, 0, 0.25);
    }
    .pg-card-low { border-left: 5px solid #22c55e; }
    .pg-card-suspicious { border-left: 5px solid #f59e0b; }
    .pg-card-high { border-left: 5px solid #ef4444; }
    .pg-card-ai { border-left: 5px solid #a855f7; }
    .pg-card-human { border-left: 5px solid #38bdf8; }
    .pg-card-uncertain { border-left: 5px solid #94a3b8; }

    .pg-card-label {
        font-size: 0.78rem;
        text-transform: uppercase;
        letter-spacing: 0.08em;
        color: #94a3b8;
        font-weight: 600;
    }
    .pg-card-value {
        font-size: 1.85rem;
        font-weight: 800;
        margin: 0.2rem 0;
        color: #f8fafc;
    }
    .pg-card-sub {
        font-size: 0.88rem;
        color: #cbd5e1;
        line-height: 1.45;
    }

    /* Badges */
    .pg-badge {
        display: inline-block;
        padding: 0.16rem 0.55rem;
        border-radius: 999px;
        font-size: 0.72rem;
        font-weight: 700;
        text-transform: uppercase;
        letter-spacing: 0.04em;
        margin-right: 0.35rem;
    }
    .pg-badge-ml { background: rgba(34, 197, 94, 0.18); color: #86efac; border: 1px solid rgba(34, 197, 94, 0.4); }
    .pg-badge-heuristic { background: rgba(56, 189, 248, 0.16); color: #7dd3fc; border: 1px solid rgba(56, 189, 248, 0.35); }
    .pg-badge-static { background: rgba(129, 140, 248, 0.18); color: #c7d2fe; border: 1px solid rgba(129, 140, 248, 0.4); }
    .pg-badge-unavail { background: rgba(148, 163, 184, 0.18); color: #cbd5e1; border: 1px solid rgba(148, 163, 184, 0.4); }
    .pg-badge-high { background: rgba(239, 68, 68, 0.2); color: #fca5a5; border: 1px solid rgba(239, 68, 68, 0.45); }
    .pg-badge-med { background: rgba(245, 158, 11, 0.2); color: #fcd34d; border: 1px solid rgba(245, 158, 11, 0.45); }
    .pg-badge-low { background: rgba(56, 189, 248, 0.16); color: #7dd3fc; border: 1px solid rgba(56, 189, 248, 0.35); }

    /* Highlighted email body */
    .pg-email-box {
        background: #0b1220;
        border: 1px solid rgba(148, 163, 184, 0.22);
        border-radius: 10px;
        padding: 1rem 1.15rem;
        font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        font-size: 0.86rem;
        line-height: 1.6;
        color: #e2e8f0;
        max-height: 420px;
        overflow-y: auto;
        white-space: normal;
        word-wrap: break-word;
    }
    .pg-mark {
        background: rgba(245, 158, 11, 0.32);
        color: #fef08a;
        padding: 0.06rem 0.24rem;
        border-radius: 4px;
        border-bottom: 2px solid #f59e0b;
        font-weight: 600;
    }

    /* Findings list */
    .pg-finding {
        background: rgba(15, 23, 42, 0.72);
        border: 1px solid rgba(148, 163, 184, 0.16);
        border-radius: 10px;
        padding: 0.75rem 0.95rem;
        margin-bottom: 0.55rem;
    }
    .pg-finding-title {
        font-weight: 700;
        color: #f1f5f9;
        font-size: 0.92rem;
    }
    .pg-finding-detail {
        color: #cbd5e1;
        font-size: 0.84rem;
        margin-top: 0.2rem;
    }
    .pg-finding-evidence {
        margin-top: 0.35rem;
        font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        font-size: 0.78rem;
        color: #fde68a;
        background: rgba(2, 6, 23, 0.65);
        padding: 0.25rem 0.5rem;
        border-radius: 6px;
        display: inline-block;
    }
    .pg-privacy-pill {
        display: inline-block;
        font-size: 0.76rem;
        color: #6ee7b7;
        background: rgba(16, 185, 129, 0.12);
        border: 1px solid rgba(16, 185, 129, 0.35);
        padding: 0.2rem 0.65rem;
        border-radius: 999px;
        margin-top: 0.55rem;
    }
</style>
"""
