"""
app.py  –  Task 1: Password Strength Checker (Streamlit dashboard)
===================================================================
Run from the task1_password_checker folder:

    streamlit run app.py

The design follows the shared cybersecurity dark theme.
The password is NEVER stored, logged, or sent anywhere beyond the
local Python process. Streamlit re-runs this script on every widget
interaction; the password only lives in the session-state dict for
the duration of the user's browser session.
"""

import sys
from pathlib import Path

import streamlit as st

# ---------------------------------------------------------------------------
# Make the shared_ui package importable when running from this folder
# ---------------------------------------------------------------------------
_REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_REPO_ROOT))

from shared_ui.theme import inject_theme, render_header, render_footer, PALETTE
from checker import analyze_password, generate_password, load_blocklist, PasswordResult

# ---------------------------------------------------------------------------
# Page configuration (must be the very first Streamlit call)
# ---------------------------------------------------------------------------
st.set_page_config(
    page_title="Password Strength Checker",
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="expanded",
)

inject_theme()

# ---------------------------------------------------------------------------
# Load blocklist once and cache it so it's not re-read on every rerun
# ---------------------------------------------------------------------------
@st.cache_resource
def get_blocklist() -> set:
    """
    Load the common-password blocklist at startup.
    @st.cache_resource means this runs only once per server session,
    not on every user interaction — important for performance.
    """
    return load_blocklist()


BLOCKLIST = get_blocklist()

# ---------------------------------------------------------------------------
# Sidebar
# ---------------------------------------------------------------------------
with st.sidebar:
    st.markdown(
        f"<h2 style='color:{PALETTE['primary']};'>🔐 Password Strength Checker</h2>",
        unsafe_allow_html=True,
    )
    st.markdown("### How it works")
    st.markdown(
        """
        1. Enter a password in the main panel.
        2. The tool checks **length**, **character variety**, **entropy**,
           and common patterns.
        3. It never stores, logs, or transmits your password.
        """
    )
    st.divider()
    st.markdown("### ⚠️ Security Limitations")
    st.markdown(
        """
        - **Entropy is a theoretical estimate** based on character-set size,
          not real randomness.
        - Crack-time values are estimates for three assumed guess rates;
          actual hash configuration and online rate limits vary.
        - Dictionary and rule-based attacks are much faster than
          brute force for human-chosen passwords.
        - This tool **cannot** test passwords against real breach databases
          like Have I Been Pwned.
        - **Never trust any single tool** to decide if a password is safe.
        """
    )
    st.divider()
    if BLOCKLIST:
        st.caption(f"🗂 Blocklist: {len(BLOCKLIST):,} common passwords loaded")
    else:
        st.warning("⚠️ Blocklist file not found. Blocklist check disabled.")

# ---------------------------------------------------------------------------
# Page header
# ---------------------------------------------------------------------------
render_header(
    "🔐 Password Strength Checker",
    "Analyze your password's strength, entropy, and crack-time estimate in real time.",
)

# ---------------------------------------------------------------------------
# Password input  — masked text field
# ---------------------------------------------------------------------------
st.markdown("### Enter a Password")
st.markdown(
    f"<small style='color:{PALETTE['muted']};'>"
    "Your password is processed locally and never stored or transmitted.</small>",
    unsafe_allow_html=True,
)

if st.button("Generate strong password", help="Creates a random 20-character password locally with Python's secrets module."):
    st.session_state["password_input"] = generate_password()
    st.rerun()

show_password = st.checkbox("Show password while editing", value=False)
password = st.text_input(
    label="Password",
    type="default" if show_password else "password",
    placeholder="Type a password to analyze…",
    key="password_input",
    help="The input is masked. Nothing is saved.",
)

# ---------------------------------------------------------------------------
# Main analysis — only runs when the user has typed something
# ---------------------------------------------------------------------------
if not password:
    # Friendly empty state
    st.markdown(
        f"""
        <div style='text-align:center; padding:3rem; color:{PALETTE["muted"]};'>
            <div style='font-size:3rem;'>🔑</div>
            <p>Enter a password above to see the strength analysis.</p>
        </div>
        """,
        unsafe_allow_html=True,
    )
else:
    # Perform analysis (password variable stays local to this run)
    result: PasswordResult = analyze_password(password, BLOCKLIST)

    # ---- Top metrics row ----
    col1, col2, col3, col4 = st.columns(4)

    def _metric_card(col, value: str, label: str, color: str, icon: str) -> None:
        """Helper: render a metric card in the given column."""
        col.markdown(
            f"""
            <div class="metric-card">
                <div class="metric-icon" aria-hidden="true">{icon}</div>
                <div class="metric-value" style="color:{color};">{value}</div>
                <div class="metric-label">{label}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    label_color = {
        "Weak":   PALETTE["danger"],
        "Medium": PALETTE["warning"],
        "Strong": PALETTE["success"],
    }.get(result.label, PALETTE["primary"])

    _metric_card(col1, str(result.score), "Strength Score", label_color, "◈")
    _metric_card(col2, result.label, "Rating", label_color, "◆")
    _metric_card(col3, f"{result.entropy:.0f} bits", "Entropy", PALETTE["primary"], "◌")
    _metric_card(col4, str(result.length), "Length (chars)", PALETTE["accent"], "#")

    st.markdown("<br>", unsafe_allow_html=True)

    # ---- Strength progress bar ----
    st.markdown("#### Strength Meter")
    # The meter combines a score-based colour with an explicit rating label.
    meter_color = (PALETTE["danger"] if result.score < 40 else
                   PALETTE["warning"] if result.score < 70 else PALETTE["success"])
    st.markdown(
        f"""<div class="strength-track" role="img" aria-label="{result.label}: {result.score} out of 100">
            <div class="strength-fill" style="width:{result.score}%; background:linear-gradient(90deg, {meter_color}99, {meter_color});"></div>
        </div><div style="display:flex;justify-content:space-between;align-items:center;margin-top:.55rem;">
            <span class="badge-{'danger' if result.score < 40 else 'warning' if result.score < 70 else 'success'}">{result.label}</span>
            <span style="color:{PALETTE['text']};font-weight:600">{result.score} / 100</span>
        </div>""",
        unsafe_allow_html=True,
    )
    badge_html = {
        "Weak":   f'<span class="badge-danger">⛔ Weak</span>',
        "Medium": f'<span class="badge-warning">⚠️ Medium</span>',
        "Strong": f'<span class="badge-success">✅ Strong</span>',
    }.get(result.label, "")
    st.markdown(badge_html, unsafe_allow_html=True)

    st.divider()

    # ---- Two-column layout for checklist and crack time ----
    left_col, right_col = st.columns([1, 1])

    with st.expander("Why this score?", expanded=False):
        st.caption("Points show each scoring contribution; penalties reduce the total. The final score is capped at 0–100.")
        for item, points in result.score_breakdown:
            sign = "+" if points > 0 else ""
            st.markdown(f"**{item}**: {sign}{points} points")

    # Rule checklist
    with left_col:
        st.markdown("#### ✅ Rule Checklist")
        for rule_text, passed in result.rules:
            icon = "✅" if passed else "❌"
            color = PALETTE["success"] if passed else PALETTE["danger"]
            st.markdown(
                f"<span style='color:{color};'>{icon}</span> {rule_text}",
                unsafe_allow_html=True,
            )

    # Crack-time scenario comparison and entropy details
    with right_col:
        st.markdown("#### Crack-Time Comparison")
        st.caption("Estimated average exhaustive-search time; real attacks may be faster.")
        for scenario, _seconds, estimate in result.crack_time_scenarios:
            st.markdown(f"**{scenario} — estimate:** {estimate}")
        st.markdown("#### 📊 Entropy Details")
        st.markdown(
            f"""
            <div class="cyber-card">
                <table style='width:100%; font-size:0.88rem;'>
                    <tr>
                        <td style='color:{PALETTE["muted"]};'>Entropy</td>
                        <td style='font-family:monospace; color:{PALETTE["primary"]};'>
                            {result.entropy:.2f} bits
                        </td>
                    </tr>
                    <tr>
                        <td style='color:{PALETTE["muted"]};'>Charset pool</td>
                        <td style='font-family:monospace; color:{PALETTE["primary"]};'>
                            {result.charset_size} characters
                        </td>
                    </tr>
                    <tr>
                        <td style='color:{PALETTE["muted"]};'>On blocklist</td>
                        <td style='color:{"#EF4444" if result.is_common else "#22C55E"};'>
                            {"Yes ⛔" if result.is_common else "No ✅"}
                        </td>
                    </tr>
                </table>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.divider()

    # ---- Improvement suggestions ----
    st.markdown("#### 💡 Improvement Suggestions")
    for tip in result.suggestions:
        st.markdown(
            f"<div style='margin:0.3rem 0; padding:0.5rem 0.8rem; "
            f"background:{PALETTE['surface']}; border-radius:8px; "
            f"border-left:3px solid {PALETTE['primary']};'>{tip}</div>",
            unsafe_allow_html=True,
        )

# ---------------------------------------------------------------------------
# Footer
# ---------------------------------------------------------------------------
render_footer()
