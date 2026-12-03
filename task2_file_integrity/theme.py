"""Task 2's glass and gradient dashboard theme."""

import streamlit as st

NAVY = "#14213D"
CREAM = "#FFF4E0"
MUTED = "#B8B2A7"
CORAL = "#FF7F6B"
ORANGE = "#FF9A6B"
ADDED = "#22C55E"
MODIFIED = "#F59E0B"
DELETED = "#EF4444"
UNCHANGED = "#94A3B8"
UNREADABLE = "#94A3B8"

PALETTE = {
    "bg": NAVY, "text": CREAM, "muted": MUTED, "primary": CORAL,
    "success": ADDED, "warning": MODIFIED, "danger": DELETED,
    "unchanged": UNCHANGED, "unreadable": UNREADABLE,
}

THEME_CSS = f"""
<style>
:root {{ color-scheme: dark; }}
html, body, [data-testid="stApp"] {{
  background: {NAVY} !important;
  color: {CREAM} !important;
  font-family: Inter, "Segoe UI", system-ui, sans-serif;
  font-size: 1.1rem;
}}
[data-testid="stApp"] {{
  background-color: {NAVY} !important;
  background-image: radial-gradient(ellipse 48% 35% at 50% 0%, rgba(255,127,107,.45) 0%, rgba(255,154,107,.28) 38%, rgba(20,33,61,0) 100%) !important;
  background-repeat: no-repeat !important;
  background-size: 100% 760px !important;
  background-attachment: scroll !important;
}}
[data-testid="stAppViewContainer"], [data-testid="stMain"] {{ background: transparent !important; color: {CREAM} !important; }}
[data-testid="stHeader"] {{ background: transparent !important; }}
[data-testid="stToolbar"], [data-testid="stSidebar"], [data-testid="collapsedControl"],
[data-testid="stSidebarCollapsedControl"], #MainMenu, footer, .stDeployButton {{ display: none !important; visibility: hidden !important; }}
.main .block-container {{ max-width: 1100px !important; padding: 3rem 2rem 5rem !important; }}
h1, h2, h3, p, label, [data-testid="stMarkdownContainer"] {{ color: {CREAM}; }}
.hero-title {{ color: {CREAM} !important; font-size: clamp(2.6rem, 5vw, 3.5rem); font-weight: 300; letter-spacing: -.045em; line-height: 1; margin: .2rem 0 .45rem; }}
.title-rule {{ display:block; width:64px; height:4px; border-radius:9px; background:{CORAL}; margin:.8rem 0 1rem; }}
.hero-subtitle {{ color: {MUTED} !important; font-size: 1.1rem; margin: 0 0 2rem; }}
.section-label {{ color: {CREAM}; font-size: 1rem; font-weight: 600; margin: 0 0 .65rem; }}
.st-key-folder_panel {{ background: rgba(255,255,255,.06); backdrop-filter: blur(14px); -webkit-backdrop-filter: blur(14px); border: 1px solid rgba(255,244,224,.14); border-radius: 16px; padding: 1.4rem 1.5rem 1.2rem; box-shadow: 0 14px 40px rgba(0,0,0,.16); margin-bottom: 1.4rem; }}
[data-baseweb="input"] > div, [data-baseweb="input"] {{ background: rgba(20,33,61,.54) !important; border-color: rgba(255,244,224,.18) !important; border-radius: 10px !important; }}
input {{ color: {CREAM} !important; font-size:1.1rem !important; }}
input::placeholder {{ color: {MUTED} !important; opacity: .8; }}
[data-baseweb="input"]:focus-within {{ border-color: {CREAM} !important; box-shadow: 0 0 0 2px rgba(255,244,224,.42) !important; }}
.stButton > button {{ min-height: 56px; height:56px; border-radius: 999px !important; padding: .35rem 1.35rem !important; font-size:1.15rem !important; font-weight: 700 !important; display:inline-flex; justify-content:center; align-items:center; gap:10px; transition: background .18s ease, color .18s ease, transform .18s ease !important; }}
.st-key-create_baseline .stButton > button {{ background: {CORAL} !important; color: {NAVY} !important; border: 1.5px solid {CORAL} !important; box-shadow: 0 8px 24px rgba(255,127,107,.18); }}
.st-key-create_baseline .stButton > button:hover {{ background: {ORANGE} !important; color: {NAVY} !important; transform: translateY(-1px); }}
.st-key-run_check .stButton > button {{ background: transparent !important; color: {CREAM} !important; border: 1.5px solid {CORAL} !important; }}
.st-key-run_check .stButton > button:hover {{ background: {CORAL} !important; color: {NAVY} !important; transform: translateY(-1px); }}
.st-key-create_baseline .stButton > button:before, .st-key-run_check .stButton > button:before {{ content: ""; display: inline-block; flex:0 0 18px; width: 18px; height: 18px; background-repeat: no-repeat; background-position: center; background-size: contain; }}
.st-key-create_baseline .stButton > button:before {{ background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='20' height='20' viewBox='0 0 24 24' fill='none' stroke='%2314213D' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'%3E%3Crect x='4' y='10' width='16' height='11' rx='2'/%3E%3Cpath d='M8 10V7a4 4 0 0 1 8 0v3'/%3E%3C/svg%3E"); }}
.st-key-run_check .stButton > button:before {{ background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='20' height='20' viewBox='0 0 24 24' fill='none' stroke='%23FFF4E0' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'%3E%3Ccircle cx='10.8' cy='10.8' r='6.8'/%3E%3Cpath d='m16 16 5 5'/%3E%3C/svg%3E"); }}
.st-key-run_check .stButton > button:hover:before {{ background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='20' height='20' viewBox='0 0 24 24' fill='none' stroke='%2314213D' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'%3E%3Ccircle cx='10.8' cy='10.8' r='6.8'/%3E%3Cpath d='m16 16 5 5'/%3E%3C/svg%3E"); }}
.st-key-run_check .stButton > button:focus {{ outline: none !important; box-shadow: none !important; }}
.st-key-run_check .stButton > button:focus-visible {{ outline: 2px solid {CREAM} !important; outline-offset: 2px !important; }}
.facts-row {{ display: grid; grid-template-columns: repeat(4,minmax(0,1fr)); gap: 1.25rem; margin: 1.9rem .2rem 2.1rem; }}
.fact {{ display: grid; grid-template-columns: 28px 1fr; column-gap: .7rem; align-items: start; }}
.fact svg {{ width: 24px; height: 24px; color: {CREAM}; grid-row: span 2; }}
.fact-label {{ color: {CREAM}; font-size: 1.05rem; font-weight: 700; }}
.fact-detail {{ color: {MUTED}; font-size: .95rem; line-height: 1.45; margin-top: .15rem; }}
[data-testid="stExpander"] {{ background: rgba(255,255,255,.06) !important; backdrop-filter: blur(14px); -webkit-backdrop-filter: blur(14px); border: 1px solid rgba(255,244,224,.14) !important; border-radius: 14px !important; margin: .65rem 0 !important; }}
[data-testid="stExpander"] summary, [data-testid="stExpander"] summary * {{ color: {CREAM} !important; font-size:1.1rem !important; }}
[data-testid="stExpander"] [data-testid="stMarkdownContainer"] {{ color: {MUTED} !important; }}
.st-key-results_panel {{ background: {NAVY} !important; margin-top: 1.4rem; padding: 1.2rem 0 1rem; }}
.results-title {{ color: {CREAM}; font-size: 1.6rem; font-weight: 450; margin: 0 0 1.2rem; }}
.summary-grid {{ display: grid; grid-template-columns: repeat(6,minmax(0,1fr)); gap: .75rem; margin: 0 0 1.3rem; }}
.summary-card {{ min-height: 112px; display: flex; flex-direction: column; align-items: center; justify-content: center; gap: .35rem; background: rgba(20,33,61,.55); border: 1px solid rgba(255,244,224,.14); border-radius: 16px; box-shadow: 0 8px 24px rgba(0,0,0,.14); }}
.summary-icon {{ width: 22px; height: 22px; }}
.summary-value {{ font-size: 2.4rem; line-height: 1; font-weight: 650; }}
.summary-label {{ color: {MUTED}; font-size: .9rem; letter-spacing: .025em; }}
.results-table-scroll {{ overflow-x: auto; max-width: 100%; margin-top: .8rem; border-radius: 16px; }}
.results-table {{ width: 100%; min-width: 760px; border-collapse: separate; border-spacing: 0; background: rgba(20,33,61,.55); border: 1px solid rgba(255,244,224,.14); border-radius: 16px; overflow: hidden; }}
.results-table th, .results-table td {{ color: {CREAM}; text-align: left; vertical-align: middle; border-bottom: 1px solid rgba(255,244,224,.1); padding: .85rem .8rem; font-size: 1rem; }}
.results-table th {{ color: {MUTED}; font-weight: 650; white-space: nowrap; }}
.results-table tr:last-child td {{ border-bottom: 0; }}
.results-table td:first-child {{ white-space: nowrap; }}
.result-file {{ overflow-wrap: anywhere; word-break: break-word; min-width: 180px; }}
.results-table code {{ color: {MUTED} !important; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 1rem; overflow-wrap: anywhere; }}
.status-badge {{ display: inline-flex; width: fit-content; align-items: center; gap: .4rem; border-radius: 999px; padding: .3rem .65rem; font-size: 1rem; font-weight: 650; }}
.verdict {{ display:flex; align-items:center; gap:.8rem; color:var(--verdict); font-size:1.25rem; padding:.85rem 1rem; border:1px solid var(--verdict); border-radius:14px; }}
.scan-details {{ display:flex; flex-wrap:wrap; gap:1rem; color:{MUTED}; font-size:1rem; padding:1rem 0; }}
.match-message {{ padding:1.2rem; border:1px solid {UNCHANGED}; border-radius:12px; color:{CREAM}; font-size:1.1rem; }}
.results-actions-spacer {{ height: 16px; }}
.saved-report {{ color: {MUTED}; margin-top: 16px; overflow-wrap: anywhere; }}
.badge-added {{ color: {ADDED}; background: rgba(34,197,94,.16); }} .badge-modified {{ color: {MODIFIED}; background: rgba(245,158,11,.16); }} .badge-deleted {{ color: {DELETED}; background: rgba(239,68,68,.16); }} .badge-unchanged, .badge-unreadable {{ color: {UNCHANGED}; background: rgba(148,163,184,.16); }}
.status-badge svg {{ width: 14px; height: 14px; }}
.st-key-download_report .stDownloadButton > button, .st-key-download_report .stButton > button {{ background: transparent !important; color: {CREAM} !important; border: 1px solid rgba(255,244,224,.25) !important; border-radius: 999px !important; }}
.stAlert {{ background: rgba(255,255,255,.06) !important; color: {CREAM} !important; border-radius: 12px !important; }}
footer {{ font-size:.9rem !important; }}
@media (max-width: 760px) {{
  .main .block-container {{ padding: 2.5rem 1rem 3rem !important; }}
  .facts-row {{ grid-template-columns: 1fr 1fr; gap: 1rem; }}
  .summary-grid {{ grid-template-columns: repeat(3,minmax(0,1fr)); }}
}}
@media (max-width: 430px) {{ .facts-row {{ grid-template-columns: 1fr; }} }}
</style>
"""


def icon_svg(name: str, color: str = CREAM, size: int = 22) -> str:
    """Return a small inline, single-color outline icon."""
    paths = {
        "hash": '<path d="M4 9h16M3 15h16M10 3 8 21m8-18-2 18"/>',
        "snapshot": '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M7 8h10M7 12h7M7 16h5"/>',
        "detect": '<path d="M12 3v4m0 10v4M3 12h4m10 0h4M5.6 5.6l2.8 2.8m7.2 7.2 2.8 2.8m0-12.8-2.8 2.8m-7.2 7.2-2.8 2.8"/><circle cx="12" cy="12" r="5"/>',
        "report": '<path d="M6 3h9l4 4v14H6z"/><path d="M14 3v5h5M9 13h7m-7 4h7"/>',
        "total": '<rect x="4" y="4" width="16" height="16" rx="3"/><path d="M8 9h8M8 13h8M8 17h5"/>',
        "modified": '<path d="m4 16-.8 4.8L8 20l11-11-4-4zM13.5 6.5l4 4"/>',
        "added": '<circle cx="12" cy="12" r="9"/><path d="M12 8v8m-4-4h8"/>',
        "deleted": '<circle cx="12" cy="12" r="9"/><path d="M8 12h8"/>',
        "unchanged": '<circle cx="12" cy="12" r="9"/><path d="m8 12 2.5 2.5L16 9"/>',
        "unreadable": '<path d="M12 3 2.8 20h18.4L12 3z"/><path d="M12 9v5m0 3h.01"/>',
        "warning": '<path d="M12 3 2.8 20h18.4L12 3z"/><path d="M12 9v5m0 3h.01"/>',
    }
    return (
        f'<svg class="summary-icon" width="{size}" height="{size}" viewBox="0 0 24 24" '
        f'fill="none" stroke="{color}" stroke-width="1.7" stroke-linecap="round" '
        f'stroke-linejoin="round" aria-hidden="true">{paths[name]}</svg>'
    )


def inject_theme() -> None:
    st.markdown(THEME_CSS, unsafe_allow_html=True)
