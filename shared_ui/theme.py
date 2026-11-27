"""Shared dark visual theme for all five Streamlit dashboards."""

import streamlit as st

PALETTE = {
    "bg": "#0B1220", "surface": "#131C33", "border": "#26334D",
    "primary": "#22D3EE", "accent": "#8B5CF6", "success": "#22C55E",
    "warning": "#F59E0B", "danger": "#EF4444", "text": "#E2E8F0", "muted": "#AAB8CC",
}

THEME_CSS = f"""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&display=swap');
html, body, [class*="css"] {{ font-family: Inter, sans-serif; background: radial-gradient(ellipse at 50% 0%, #22D3EE12, transparent 42%), linear-gradient(135deg, #0B1220, #14193A); background-attachment: fixed; color: {PALETTE['text']}; }}
.stApp, [data-testid="stAppViewContainer"] {{ background: radial-gradient(ellipse at 50% 0%, #22D3EE12, transparent 42%), linear-gradient(135deg, #0B1220, #14193A) !important; background-attachment: fixed !important; color: {PALETTE['text']}; }}
.main .block-container {{ background: transparent; padding-top: 1.5rem; max-width: 1100px; }}
section[data-testid="stSidebar"] {{ background: linear-gradient(180deg, #10182C, #0D1527); border-right: 1px solid {PALETTE['border']}; }}
section[data-testid="stSidebar"] * {{ color: {PALETTE['text']}; }}
section[data-testid="stSidebar"] h1, section[data-testid="stSidebar"] h2, section[data-testid="stSidebar"] h3 {{ color: {PALETTE['primary']}; }}
.gradient-header {{ background: linear-gradient(115deg, #0891B2, #4F46E5 55%, #7C3AED); border: 1px solid #67E8F966; border-radius: 14px; padding: 1.3rem 1.5rem; margin-bottom: 1.2rem; box-shadow: 0 10px 30px #080f2580; }}
.gradient-header h1 {{ color: #fff; -webkit-text-fill-color: #fff; font-size: 1.9rem; font-weight: 700; margin: 0 0 .3rem; }}
.gradient-header p {{ color: #E0F2FE; font-size: .95rem; margin: 0; }}
.cyber-card, .metric-card {{ background: linear-gradient({PALETTE['surface']}, {PALETTE['surface']}) padding-box, linear-gradient(135deg, #22D3EE55, #8B5CF644) border-box; border: 1px solid transparent; box-shadow: 0 6px 20px #0004; transition: box-shadow .2s ease, transform .2s ease; }}
.cyber-card {{ border-radius: 14px; padding: 1.2rem 1.4rem; margin-bottom: 1rem; }}
.metric-card {{ border-radius: 12px; padding: 1rem; text-align: center; }}
.cyber-card:hover, .metric-card:hover {{ box-shadow: 0 0 22px #22D3EE22, 0 10px 26px #0005; transform: translateY(-2px); }}
.metric-card .metric-icon {{ font-size: 1rem; margin-bottom: .25rem; }}
.metric-card .metric-value {{ font-size: 2rem; font-weight: 700; color: {PALETTE['primary']}; }}
.metric-card .metric-label {{ font-size: .8rem; color: {PALETTE['muted']}; text-transform: uppercase; letter-spacing: .08em; }}
.badge-success, .badge-warning, .badge-danger {{ border-radius: 20px; padding: .2rem .7rem; font-size: .8rem; font-weight: 600; }}
.badge-success {{ background: #22C55E22; color: #22C55E; border: 1px solid #22C55E55; }}
.badge-warning {{ background: #F59E0B22; color: #F59E0B; border: 1px solid #F59E0B55; }}
.badge-danger {{ background: #EF444422; color: #EF4444; border: 1px solid #EF444455; }}
.mono {{ font-family: 'JetBrains Mono', monospace; background: {PALETTE['bg']}; border: 1px solid {PALETTE['border']}; border-radius: 8px; padding: .5rem .8rem; font-size: .85rem; word-break: break-all; }}
input[type="text"], input[type="password"], textarea {{ background-color: {PALETTE['surface']} !important; border: 1px solid {PALETTE['border']} !important; color: {PALETTE['text']} !important; border-radius: 10px !important; }}
input:focus, textarea:focus, [data-baseweb="input"]:focus-within {{ border-color: {PALETTE['primary']} !important; box-shadow: 0 0 0 2px #22D3EE55 !important; }}
.stButton > button {{ background: linear-gradient(135deg, {PALETTE['primary']}, {PALETTE['accent']}); color: {PALETTE['bg']}; border: 0; border-radius: 10px; font-weight: 600; padding: .4rem 1.4rem; transition: opacity .2s; }}
.stButton > button:hover {{ opacity: .85; }}
.strength-track {{ height: 12px; background: {PALETTE['bg']}; border: 1px solid #334155; border-radius: 999px; overflow: hidden; }}
.strength-fill {{ height: 100%; border-radius: inherit; transition: width .45s ease, background .3s ease; }}
.stProgress > div > div > div {{ background: linear-gradient(90deg, #EF4444, #F59E0B, #22C55E); border-radius: 999px; }}
.footer {{ text-align: center; color: {PALETTE['muted']}; font-size: .78rem; margin-top: 2rem; padding-top: 1rem; border-top: 1px solid {PALETTE['border']}; }}
.rule-pass {{ color: {PALETTE['success']}; }} .rule-fail {{ color: {PALETTE['danger']}; }}
.dataframe {{ background-color: {PALETTE['surface']} !important; }}
</style>
"""


def inject_theme() -> None:
    """Inject the shared CSS theme into the current page."""
    st.markdown(THEME_CSS, unsafe_allow_html=True)


def render_header(title: str, subtitle: str) -> None:
    """Render the gradient page header banner."""
    st.markdown(f'<div class="gradient-header"><h1>{title}</h1><p>{subtitle}</p></div>', unsafe_allow_html=True)


def render_footer() -> None:
    """Render the standard educational disclaimer footer."""
    st.markdown('<div class="footer">⚠️ Educational project. Not a substitute for professional security tools.</div>', unsafe_allow_html=True)


def render_card(content_html: str) -> None:
    """Wrap HTML in a shared styled card."""
    st.markdown(f'<div class="cyber-card">{content_html}</div>', unsafe_allow_html=True)
