"""
scanner.py  –  Task 3: Local Network Port Scanner (core logic)
=============================================================
⚠️  ETHICAL USE NOTICE:
   Only scan hosts you own or have explicit written permission to scan.
   Unauthorized port scanning is illegal in many jurisdictions.
   This tool enforces restrictions to localhost and private IP ranges.

How it works:
  - For each port in the target range, attempt a TCP connect().
  - If connect() succeeds → port is Open.
  - If connect() times out → port is Filtered/Unreachable.
  - If connect() is refused → port is Closed.
  - Uses a ThreadPoolExecutor to scan multiple ports concurrently.
  - Hard-capped at MAX_WORKERS threads to avoid resource exhaustion.
"""

import ipaddress
import errno
import socket
import concurrent.futures
from dataclasses import dataclass
from typing import Generator

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
# Maximum number of concurrent scanning threads.
# Keeping this low avoids overwhelming the network stack or the target.
MAX_WORKERS: int = 100

# Default TCP connect timeout in seconds.
# A very short timeout speeds up scanning but may misclassify slow hosts.
DEFAULT_TIMEOUT: float = 0.5

# Well-known port-to-service mapping (the most commonly encountered ports).
# This is a subset; a full list would be /etc/services on Linux.
SERVICE_NAMES: dict[int, str] = {
    20:   "FTP Data",
    21:   "FTP",
    22:   "SSH",
    23:   "Telnet",
    25:   "SMTP",
    53:   "DNS",
    67:   "DHCP Server",
    68:   "DHCP Client",
    69:   "TFTP",
    80:   "HTTP",
    110:  "POP3",
    119:  "NNTP",
    123:  "NTP",
    135:  "RPC",
    137:  "NetBIOS Name",
    138:  "NetBIOS Datagram",
    139:  "NetBIOS Session",
    143:  "IMAP",
    161:  "SNMP",
    194:  "IRC",
    389:  "LDAP",
    443:  "HTTPS",
    445:  "SMB",
    465:  "SMTPS",
    514:  "Syslog",
    587:  "SMTP Submission",
    631:  "CUPS (Printing)",
    636:  "LDAPS",
    993:  "IMAPS",
    995:  "POP3S",
    1080: "SOCKS Proxy",
    1194: "OpenVPN",
    1433: "MSSQL",
    1521: "Oracle DB",
    1723: "PPTP VPN",
    2049: "NFS",
    2082: "cPanel",
    2083: "cPanel SSL",
    3000: "Node/Rails Dev",
    3306: "MySQL",
    3389: "RDP (Remote Desktop)",
    4000: "Dev Server",
    4444: "Metasploit / RAT",
    5000: "Flask Dev",
    5432: "PostgreSQL",
    5900: "VNC",
    5901: "VNC-1",
    6379: "Redis",
    6881: "BitTorrent",
    8000: "HTTP Alt",
    8080: "HTTP Alt / Proxy",
    8443: "HTTPS Alt",
    8888: "Jupyter Notebook",
    9200: "Elasticsearch",
    9300: "Elasticsearch Cluster",
    27017: "MongoDB",
    27018: "MongoDB Shard",
    50000: "SAP",
}

# "Top 20" common ports — scanned by default when the user doesn't specify a range.
DEFAULT_PORTS: list[int] = [
    21, 22, 23, 25, 53, 80, 110, 139, 143, 443,
    445, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 27017, 27018,
]

# Private IPv4 ranges per RFC 1918.  Only these (and localhost) are allowed.
_PRIVATE_NETWORKS = [
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("127.0.0.0/8"),        # loopback
    ipaddress.IPv6Network("::1/128"),             # IPv6 loopback
]


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------
@dataclass
class PortResult:
    """
    Result for a single port scan attempt.

    Attributes:
        port:    Port number (1–65535).
        status:  "Open", "Closed", or "Filtered".
        service: Friendly service name, or empty string if unknown.
        banner:  Unused compatibility field; the scanner does not grab banners.
    """
    port:    int
    status:  str    # "Open" | "Closed" | "Filtered"
    service: str
    banner:  str = ""


# ---------------------------------------------------------------------------
# Target validation (ethical-use safeguard)
# ---------------------------------------------------------------------------
def _resolve_allowed_target(host: str) -> str | None:
    """Resolve once and accept only when every answer is in an explicit range."""
    if not isinstance(host, str) or not host.strip():
        return None
    try:
        addr_info = socket.getaddrinfo(host.strip(), None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except (socket.gaierror, TypeError, ValueError):
        return None
    if not addr_info:
        return None

    addresses = []
    for entry in addr_info:
        try:
            ip_text = entry[4][0].split("%", 1)[0]
            address = ipaddress.ip_address(ip_text)
        except (IndexError, TypeError, ValueError):
            return None
        if not any(address in network for network in _PRIVATE_NETWORKS):
            return None
        addresses.append((address, entry[4][0]))

    for address, text in addresses:
        if address.version == 4:
            return text
    return addresses[0][1]


def is_allowed_target(host: str) -> bool:
    """
    Return True only if `host` resolves to localhost or a private IP range.

    This is a safeguard to prevent accidental scanning of public internet hosts.
    It does NOT replace the need for explicit authorization from the target owner.

    Args:
        host: Hostname or IP address string.

    Returns:
        True if the target is localhost or in a private RFC 1918 range.
    """
    return _resolve_allowed_target(host) is not None


def resolve_host(host: str) -> str:
    """
    Resolve and validate a hostname, returning the approved address to scan.

    Args:
        host: Hostname or IP string.

    Returns:
        Resolved IPv4 or IPv6 address string.

    Raises:
        socket.gaierror: If resolution fails or an address is not allowed.
    """
    resolved = _resolve_allowed_target(host)
    if resolved is None:
        raise socket.gaierror(f"Host is invalid or outside allowed private ranges: {host!r}")
    return resolved


# ---------------------------------------------------------------------------
# Single-port scan
# ---------------------------------------------------------------------------
def scan_port(host: str, port: int, timeout: float = DEFAULT_TIMEOUT) -> PortResult:
    """
    Attempt a TCP connect to `host`:`port` and classify the result.

    Status classification:
      Open     — connect() succeeded (service is accepting connections)
      Closed   — connect() was actively refused (RST packet / ECONNREFUSED)
      Filtered — timed out or other network error (firewall drop, unreachable)

    This is a "TCP connect scan" — the most reliable type, but also the
    most visible to firewalls and intrusion detection systems.

    Args:
        host:    Target hostname or IP.
        port:    TCP port to test (1–65535).
        timeout: Seconds to wait before giving up.

    Returns:
        A PortResult with status, service name.
    """
    service = SERVICE_NAMES.get(port, "")

    refused_codes = {errno.ECONNREFUSED, 111, 10061}
    filtered_codes = {
        errno.EAGAIN, errno.EWOULDBLOCK, errno.ETIMEDOUT,
        errno.EHOSTUNREACH, errno.ENETUNREACH,
        10035, 10060, 10051, 10065,
    }

    try:
        try:
            address = ipaddress.ip_address(host.split("%", 1)[0])
            family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
        except ValueError:
            family = socket.AF_INET
        sockaddr = (host, port, 0, 0) if family == socket.AF_INET6 else (host, port)
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            # Set timeout before attempting to connect.
            # Without a timeout, the call could hang for minutes.
            sock.settimeout(timeout)
            result_code = sock.connect_ex(sockaddr)

        if result_code == 0:
            status = "Open"
        elif result_code in refused_codes:
            status = "Closed"
        elif result_code in filtered_codes:
            status = "Filtered"
        else:
            status = "Filtered"
        return PortResult(port=port, status=status, service=service)

    except socket.timeout:
        # The connection attempt timed out = Filtered or unreachable
        return PortResult(port=port, status="Filtered", service=service)
    except OSError:
        # Other network-level errors (host unreachable, etc.) = Filtered
        return PortResult(port=port, status="Filtered", service=service)


# ---------------------------------------------------------------------------
# Multi-threaded scan
# ---------------------------------------------------------------------------
def scan_ports(
    host:    str,
    ports:   list[int],
    timeout: float = DEFAULT_TIMEOUT,
    max_workers: int = MAX_WORKERS,
) -> Generator[PortResult, None, None]:
    """
    Scan a list of ports concurrently using a thread pool.

    Why threads?  Each `scan_port()` call blocks on a network I/O timeout.
    Running them in parallel (I/O-bound) dramatically reduces total scan time.
    The GIL doesn't hurt us here because threads release it during socket ops.

    Args:
        host:        Target hostname or IP.
        ports:       List of port numbers to scan.
        timeout:     Per-port connection timeout in seconds.
        max_workers: Maximum number of concurrent threads.

    Yields:
        PortResult objects as each scan completes (order not guaranteed).
    """
    resolved_host = _resolve_allowed_target(host)
    if resolved_host is None:
        raise ValueError("Target must resolve exclusively to localhost or an allowed private IP range")
    if not ports:
        return
    worker_count = max(1, min(int(max_workers), MAX_WORKERS, len(ports)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=worker_count) as executor:
        # Submit all scan tasks to the thread pool at once
        future_to_port = {
            executor.submit(scan_port, resolved_host, port, timeout): port
            for port in ports
        }
        # Yield results as they complete (not in submission order)
        for future in concurrent.futures.as_completed(future_to_port):
            try:
                yield future.result()
            except Exception:
                # If a thread crashes unexpectedly, yield a Filtered result
                port = future_to_port[future]
                yield PortResult(port=port, status="Filtered", service=SERVICE_NAMES.get(port, ""))
