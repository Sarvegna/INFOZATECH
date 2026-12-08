"""Self-contained visual theme for the Task 3 port scanner dashboard."""

BACKGROUND = "#06222E"
CARD = "#0C3142"
TEXT = "#E2E8F0"
MUTED = "#94A3B8"
BLUE = "#3B82F6"
ICE = "#BAE6FD"
RED = "#EF4444"
AMBER = "#F59E0B"
GREEN = "#22C55E"
GREY = "#94A3B8"

CSS = f"""
<style>
:root {{ color-scheme: dark; }}
.stApp {{ background: radial-gradient(ellipse 70% 440px at 50% 0%, rgba(59,130,246,.24), transparent 76%), {BACKGROUND}; color: {TEXT}; font-size: 1.25rem; }}
[data-testid="stHeader"] {{ background: transparent; }}
[data-testid="stSidebar"], [data-testid="collapsedControl"] {{ display:none; }}
footer, #MainMenu, [data-testid="stDeployButton"] {{ visibility:hidden; }}
.block-container {{ max-width:1100px; padding-top:2.4rem; padding-bottom:3rem; }}
h1 {{ color:{TEXT}; font-size:4rem !important; font-weight:300 !important; letter-spacing:-.04em; margin-bottom:.2rem !important; }}
h1:after {{ content:""; display:block; width:82px; height:4px; border-radius:9px; background:{BLUE}; margin-top:.55rem; box-shadow:0 0 20px rgba(59,130,246,.65); }}
h2,h3,h4 {{ color:{ICE} !important; font-size:1.25rem !important; }}
label, [data-testid="stWidgetLabel"] {{ font-size:1.15rem !important; color:{TEXT} !important; }}
input, textarea, [data-baseweb="select"] *, [data-baseweb="input"] input {{ font-size:1.15rem !important; }}
[data-testid="stVerticalBlockBorderWrapper"] {{ background:rgba(255,255,255,.06); backdrop-filter:blur(14px); border:1px solid rgba(226,232,240,.18); border-radius:16px; padding:1.1rem 1.25rem; }}
div.stButton {{ display:flex; justify-content:center; margin:24px 0 32px; }}
div.stButton > button, div.stDownloadButton > button {{ border-radius:999px; font-size:1.3rem !important; font-weight:700; min-height:3.2rem; }}
div.stButton > button[kind="primary"] {{ background:{BLUE}; color:{BACKGROUND}; border:1px solid {BLUE}; }}
div.stButton > button[kind="primary"]:disabled {{ opacity:.4 !important; cursor:not-allowed !important; transition:none !important; box-shadow:none !important; }}
div.stButton > button[kind="primary"]:disabled:hover {{ opacity:.4 !important; background:{BLUE} !important; color:{BACKGROUND} !important; transform:none !important; box-shadow:none !important; }}
div.stButton > button:focus, input:focus {{ outline:2px solid {ICE} !important; outline-offset:2px; }}
[data-testid="stMetricValue"] {{ font-size:3rem !important; }}
[data-testid="stMetricLabel"] {{ font-size:1rem !important; text-transform:uppercase; }}
table {{ font-size:1.15rem !important; }}
th {{ font-size:1rem !important; text-transform:uppercase; }}
.stCaption, [data-testid="stCaptionContainer"] {{ font-size:1rem !important; }}
.subtitle {{ color:{MUTED}; margin-top:.4rem; margin-bottom:1.6rem; font-size:1.4rem; }}
.banner {{ padding:1rem 1.2rem; border-radius:14px; border:1px solid rgba(226,232,240,.18); background:rgba(255,255,255,.06); margin:.7rem 0 1rem; font-size:1.25rem; }}
.banner strong {{ font-size:1.5rem; font-weight:700; }}
.scan-status {{ display:flex; align-items:center; justify-content:center; gap:.65rem; width:max-content; max-width:100%; margin:24px auto; padding:.65rem 1.15rem; border:1px solid rgba(186,230,253,.34); border-radius:999px; color:{ICE}; background:rgba(12,49,66,.82); font-size:1.15rem; }}
.scan-status svg {{ width:1.25em; height:1.25em; flex:none; }}
.scan-status.pending {{ color:{AMBER}; border-color:rgba(245,158,11,.45); }}
.scan-status.running {{ color:{ICE}; }}
.scan-status.done {{ color:{GREEN}; border-color:rgba(34,197,94,.42); }}
.chip {{ display:inline-flex; align-items:center; gap:.38rem; padding:.22rem .62rem; margin:.2rem .25rem .2rem 0; border-radius:999px; font-size:1.1rem; font-weight:650; border:1px solid currentColor; }}
.streamlit-expanderHeader, [data-testid="stExpander"] summary {{ font-size:1.25rem !important; }}
[data-testid="stExpander"] {{ margin-top:24px; }}
.risk-high {{ color:{RED}; }} .risk-review {{ color:{AMBER}; }} .status-open {{ color:{GREEN}; }} .status-closed {{ color:{GREEN}; }} .status-filtered {{ color:{GREY}; }}
.footer-note {{ text-align:center; color:{MUTED}; margin-top:2rem; font-size:1rem; }}
</style>
"""


def inject_theme() -> None:
    import streamlit as st
    st.markdown(CSS, unsafe_allow_html=True)
