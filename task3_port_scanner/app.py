"""Task 3: educational, authorization-gated local network port scanner."""

import csv
import io
import json
import time

import streamlit as st

from theme import AMBER, BLUE, GREEN, GREY, ICE, MUTED, RED, TEXT, inject_theme
from scanner import (
    DEFAULT_PORTS, DEFAULT_TIMEOUT, MAX_WORKERS, SERVICE_NAMES,
    is_allowed_target, resolve_host, scan_ports,
)

st.set_page_config(page_title="Local Network Port Scanner", layout="centered", initial_sidebar_state="collapsed")
inject_theme()

SCAN_ICON = '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" aria-hidden="true"><circle cx="12" cy="12" r="9" stroke="currentColor" stroke-width="1.8"/><path d="M12 12 18.4 6M12 3v2M21 12h-2M12 21v-2M3 12h2" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/><circle cx="12" cy="12" r="1.5" fill="currentColor"/></svg>'
PENDING_ICON = '<svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><circle cx="12" cy="12" r="9" stroke="currentColor" stroke-width="1.8"/><path d="M12 7v6m0 4h.01" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>'
DONE_ICON = '<svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><circle cx="12" cy="12" r="9" stroke="currentColor" stroke-width="1.8"/><path d="m8 12 2.6 2.6L16.5 9" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>'


def display_rows(results):
    """Shape scanner results for this dashboard without changing scan behavior."""
    high_risk = {21: "FTP can send credentials without encryption", 23: "Telnet sends passwords in plain text",
                 3389: "Remote desktop is a frequent attack target", 445: "SMB exposure can enable lateral movement",
                 3306: "MySQL should not be exposed to untrusted networks", 5432: "PostgreSQL should not be exposed to untrusted networks",
                 1433: "MSSQL should not be exposed to untrusted networks", 27017: "MongoDB may expose data if poorly secured",
                 6379: "Redis should not be exposed to untrusted networks"}
    rows = []
    for result in sorted(results, key=lambda item: item.port):
        rows.append({"port": result.port, "status": result.status,
                     "service": result.service or SERVICE_NAMES.get(result.port, "Unknown"),
                     "risk": ("High" if result.port in high_risk else "Review") if result.status == "Open" else "",
                     "note": high_risk.get(result.port, "Confirm this service is intended to be reachable") if result.status == "Open" else ""})
    return rows


def icon_word(icon, word):
    return f"<span aria-label='{word}'>{icon} <strong>{word}</strong></span>"


st.title("Local Network Port Scanner")
st.markdown('<div class="subtitle">An educational TCP scanner for authorized localhost and private network targets.</div>', unsafe_allow_html=True)

with st.container(border=True):
    st.subheader("Target")
    host_col, timeout_col = st.columns([3, 1])
    target_host = host_col.text_input("Host", "127.0.0.1", help="Hostnames must resolve to localhost or a private address.")
    host_col.caption("Only localhost and private addresses (10.x, 172.16-31.x, 192.168.x) can be scanned.")
    timeout_val = timeout_col.number_input("Timeout (seconds)", min_value=0.1, max_value=5.0, value=3.0, step=0.1)
    mode = st.radio("Ports", ["Common ports", "Port range", "Custom list"], horizontal=True)
    ports_to_scan = []
    if mode == "Port range":
        p1, p2 = st.columns(2)
        start_port = p1.number_input("Start port", min_value=1, max_value=65535, value=1)
        end_port = p2.number_input("End port", min_value=1, max_value=65535, value=1024)
        if start_port <= end_port:
            ports_to_scan = list(range(int(start_port), int(end_port) + 1))
    elif mode == "Custom list":
        custom = st.text_input("Port numbers (comma-separated)", "22,80,443,3306,8080")
        try:
            ports_to_scan = [int(p.strip()) for p in custom.split(",") if p.strip()]
            if any(p < 1 or p > 65535 for p in ports_to_scan):
                ports_to_scan = []
                st.error("Port numbers must be between 1 and 65535.")
        except ValueError:
            st.error("Enter port numbers separated by commas.")
    else:
        ports_to_scan = list(DEFAULT_PORTS)
    if mode == "Common ports":
        st.caption(f"Preset: {len(DEFAULT_PORTS)} common ports")
    workers = st.slider("Worker count", min_value=1, max_value=MAX_WORKERS, value=min(32, MAX_WORKERS))
    st.caption(f"{len(ports_to_scan)} ports selected")

st.markdown(f'''<div class="banner" style="border-color:{AMBER}88"><strong style="color:{AMBER}">Authorization required</strong><br><span>Only scan systems you own or have explicit written permission to test. Scanning is limited to localhost and private IP addresses.</span></div>''', unsafe_allow_html=True)
authorized = st.checkbox("I confirm I am authorized to scan this host.")
if not ports_to_scan:
    st.warning("Choose a valid, non-empty port selection before scanning.")

def show_scan_status(kind, message, icon):
    status_slot.markdown(f'<div class="scan-status {kind}">{icon}<span>{message}</span></div>', unsafe_allow_html=True)


status_slot = st.empty()
if authorized:
    show_scan_status("ready", "Ready to scan", SCAN_ICON)
else:
    show_scan_status("pending", "Tick the authorization box to enable scanning", PENDING_ICON)
start_scan = st.button("Start Scan", type="primary", icon=":material/radar:", disabled=not (authorized and bool(ports_to_scan)), use_container_width=True)

if start_scan:
    show_scan_status("running", "Scanning...", SCAN_ICON)
    if not target_host.strip():
        st.error("Enter a host name or IP address to scan.")
    else:
        resolved = None
        try:
            resolved = resolve_host(target_host.strip())
        except Exception:
            st.error("That host name is invalid or unreachable. Check the spelling and network connection, then try again.")
        if resolved is not None and not is_allowed_target(target_host.strip()):
            st.error("That target is blocked. This scanner only permits localhost and private IP addresses (10/8, 172.16/12, 192.168/16).")
        elif resolved is not None:
            st.info(f"Scanning {target_host.strip()} ({resolved}) across {len(ports_to_scan)} ports…")
            progress = st.progress(0)
            results = []
            started = time.monotonic()
            for i, result in enumerate(scan_ports(resolved, ports_to_scan, timeout=float(timeout_val), max_workers=min(int(workers), MAX_WORKERS))):
                results.append(result)
                progress.progress((i + 1) / len(ports_to_scan))
            elapsed = time.monotonic() - started
            progress.empty()
            show_scan_status("done", "Scan complete", DONE_ICON)

            rows = display_rows(results)
            opened = [row for row in rows if row["status"] == "Open"]
            closed = [row for row in rows if row["status"] == "Closed"]
            filtered = [row for row in rows if row["status"] == "Filtered"]
            if filtered and len(filtered) == len(results):
                st.warning("No ports replied. The host may be unreachable, or a firewall may be blocking the scan.")
            high_count = sum(row["risk"] == "High" for row in opened)
            st.subheader("Results")
            st.markdown(
                f'''<div style="display:flex;flex-wrap:wrap;gap:.8rem 1.2rem;margin:.2rem 0 1rem">
                <span style="color:{RED}">● High-risk open port</span>
                <span style="color:{AMBER}">◆ Open port, review</span>
                <span style="color:{GREEN}">✓ Closed</span>
                <span style="color:{GREY}">● Filtered (no reply)</span></div>''',
                unsafe_allow_html=True,
            )
            verdict = f"{len(opened)} open port{'s' if len(opened) != 1 else ''} found - {high_count} high-risk" if opened else "No open ports found"
            verdict_color = RED if high_count else (AMBER if opened else GREEN)
            verdict_icon = "●" if opened else "✓"
            st.markdown(f'<div class="banner" style="border-color:{verdict_color}88;color:{verdict_color}">{icon_word(verdict_icon, verdict)}</div>', unsafe_allow_html=True)
            metric_cols = st.columns(4)
            for col, value, label in zip(metric_cols, [len(results), len(opened), len(closed), len(filtered)], ["Scanned", "Open", "Closed", "Filtered"]):
                col.metric(label, value)
            st.caption(f"Completed in {elapsed:.1f} seconds")

            st.markdown("#### OPEN PORTS")
            if opened:
                st.markdown("| Port | Service | Risk | Note |\n|---:|---|---|---|\n" + "\n".join(f"| {r['port']} | {r['service']} | <span class='chip {'risk-high' if r['risk']=='High' else 'risk-review'}'>{r['risk']}</span> | {r['note']} |" for r in opened), unsafe_allow_html=True)
            else:
                st.caption("No open ports to show.")

            closed_expander = st.expander(f"CLOSED PORTS · {len(closed)}", expanded=len(closed) <= 50)
            with closed_expander:
                if closed:
                    st.markdown(" ".join(f"<span class='chip status-closed'>✓ Closed {r['port']}</span>" for r in closed), unsafe_allow_html=True)
                else: st.caption("No closed ports.")
            with st.expander(f"FILTERED PORTS · {len(filtered)}", expanded=True):
                st.caption("No reply. A firewall may be blocking these, or the host is down.")
                if filtered:
                    st.markdown(" ".join(f"<span class='chip status-filtered'>● Filtered {r['port']}</span>" for r in filtered), unsafe_allow_html=True)
                else: st.caption("No filtered ports.")

            json_data = json.dumps([{"Port": r.port, "Status": r.status, "Service": r.service or "Unknown", "Banner": r.banner} for r in sorted(results, key=lambda x: x.port)], indent=2)
            csv_out = io.StringIO()
            writer = csv.writer(csv_out)
            writer.writerow(["Port", "Status", "Service", "Banner"])
            writer.writerows([[r.port, r.status, r.service or "Unknown", r.banner] for r in sorted(results, key=lambda x: x.port)])
            d1, d2 = st.columns(2)
            d1.download_button("Download JSON", json_data, "port-scan-results.json", "application/json")
            d2.download_button("Download CSV", csv_out.getvalue(), "port-scan-results.csv", "text/csv")

with st.expander("Why exposed ports matter"):
    st.write("A port is a numbered door on a computer. An open port means a program is listening and will answer anyone who can reach it. Each open port adds to the machine's attack surface, which is why attackers scan for them first. Open isn't automatically bad (a web server needs 80 or 443). The question is: should this port be open, and who can reach it?")
    st.markdown("""
| Port | Service | Why review it |
|---:|---|---|
| 21 | FTP | Often unencrypted |
| 23 | Telnet | Passwords in plain text |
| 445 | SMB | Exploited by worms like WannaCry |
| 3389 | RDP | Brute-force and ransomware target |
| 3306 / 5432 / 1433 / 27017 / 6379 | Databases | Data shouldn't be reachable from the network |
""")
    st.write("Fix: close what you don't need, firewall the rest, keep software updated.")
with st.expander("How it works"):
    st.markdown("""
1. **Safety check:** only localhost and private addresses are accepted, and you must confirm authorization.
2. **Ports:** choose the preset, a range, or a list.
3. **Workers:** check ports at the same time.
4. Each worker tries a TCP connection and waits up to the timeout.
5. **Classify:** connects = open, refused = closed, no reply = filtered.
6. Results are sorted by port with service and risk.

#### Workers
A worker is a helper thread that checks one port at a time. Most of a scan is spent waiting for replies, so many workers can wait together. Time is about (ports / workers) x timeout. For 1,000 ports at 0.5 s: 1 worker takes about 8 minutes, 100 take about 5 seconds. Too many workers can overload your computer or network, trigger firewall alerts and cause false 'filtered' results. Workers beyond the port count do nothing. 20 to 50 is a sensible range.

#### Timeout
Too short and slow replies look filtered; too long and the scan drags. On Windows, closed localhost ports answer slowly, so use about 2 seconds for accurate results.
""")
with st.expander("Security Limitations"):
    st.markdown("""
- TCP connect scans are visible to monitoring systems.
- UDP is not scanned.
- Service labels are inferred from port numbers, not service fingerprinting.
- Results do not check software versions or vulnerabilities.
- Filtered may mean a firewall is dropping packets or the host is down.

Private does not mean permitted: scanning a private network still needs permission.
""")
st.markdown('<div class="footer-note">Educational project. Authorized targets only.</div>', unsafe_allow_html=True)
