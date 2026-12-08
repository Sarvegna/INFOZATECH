# Task 3: Local Network Port Scanner

> **Cybersecurity Internship Project 3 of 5**  
> For educational and authorized use only. Scan only systems you own or have explicit permission to test.

## Overview

An educational TCP connect scanner that reports open, closed, and filtered ports on localhost and explicitly allowed private IP ranges. The dashboard requires an authorization confirmation before each scan.

## Features

- TCP connect scans with Open, Closed, and Filtered results.
- Port selection by common-ports preset, range, or custom list.
- Concurrent workers, capped at 100 and at the number of selected ports.
- Service names and risk badges for open ports.
- Separate Open, Closed, and Filtered result lists.
- Download complete scan results as JSON or CSV.
- Dashboard progress, summary counts, and authorization gate.
- Command-line interface for scripted local and private-network scans.

## Target rule

Only localhost and private addresses (10.x, 172.16-31.x, 192.168.x) can be scanned. The scanner also permits the IPv4 loopback range. A private address does not grant permission: obtain authorization before scanning a network.

## Dashboard colour guide

- Red icon — High-risk open port.
- Amber icon — Open port, review.
- Green check — Closed.
- Grey icon — Filtered (no reply).

Each status is shown with an icon and a text label; colour is an additional cue.

## Workers and timeout

A worker is a helper thread that checks one port at a time. Most of a scan is spent waiting for replies, so multiple workers can wait together. Approximate scan time is `(ports / workers) x timeout`. For 1,000 ports at 0.5 seconds, 1 worker takes about 8 minutes and 100 workers about 5 seconds.

Too many workers can overload your computer or network, trigger firewall alerts, and cause false “filtered” results. Workers beyond the port count do nothing; 20 to 50 is a sensible range. The scanner caps workers at 100 and at the number of selected ports.

A timeout that is too short can make slow replies look filtered; one that is too long makes scans drag. On Windows, closed localhost ports can answer slowly, so use about 2 seconds for accurate results.

## Safe localhost test

In one terminal, start a temporary web server bound only to loopback:

```bash
python -m http.server 8000 --bind 127.0.0.1
```

In another terminal, open the dashboard, set Host to `127.0.0.1`, select **Custom list** and enter `8000`, confirm authorization, then start the scan. The port should appear as open. Stop the temporary server with Ctrl+C when finished.

## Installation and usage

```bash
cd task3_port_scanner
pip install -r requirements.txt

# Dashboard
streamlit run app.py

# CLI examples
python cli.py --host 127.0.0.1
python cli.py --host 192.168.1.1 --start 1 --end 1024
python cli.py --host localhost --ports 22,80,443,8080
```

## Ethical use notice

This tool is for authorized security testing only. Unauthorized port scanning may be illegal. Always obtain explicit permission before scanning systems or networks you do not own.

## Security limitations

- TCP connect scans are visible to monitoring systems and may be logged.
- UDP ports are not scanned.
- Filtered means no reply; a firewall may be dropping packets, or the host may be down.
- Service names are inferred from port numbers and are not verified by service fingerprinting.
- The scanner does not identify software versions or check for CVEs.
- Private does not mean permitted: scanning a private network still needs permission.
