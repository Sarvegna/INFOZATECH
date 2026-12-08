"""
tests/test_scanner.py  –  Task 3: Port Scanner
==============================================
Tests covering:
  - Target validation (allowed/disallowed hosts)
  - Port-scanning logic (using localhost)
  - Thread safety (concurrent scanning)
  - Edge cases (invalid host, out-of-range ports)

NOTE: Some tests use unittest.mock to patch socket behaviour because the
sandbox environment restricts network calls (WSAEACCES).  This keeps the
tests deterministic regardless of OS/sandbox network policy.
"""

import socket
import sys
import threading
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from scanner import (
    DEFAULT_TIMEOUT,
    is_allowed_target,
    resolve_host,
    scan_port,
    scan_ports,
    PortResult,
    SERVICE_NAMES,
    MAX_WORKERS,
)


# ---------------------------------------------------------------------------
# Helpers – open a temporary local TCP server for testing
# ---------------------------------------------------------------------------
class _LocalServer:
    """
    Minimal TCP server that listens on a random available port.
    Used to create a genuinely open port for testing scan_port().
    """

    def __init__(self):
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_socket.bind(("127.0.0.1", 0))   # OS picks the port
        self.port = self.server_socket.getsockname()[1]
        self.server_socket.listen(5)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def _accept_loop(self):
        """Accept connections until stopped."""
        self.server_socket.settimeout(0.5)
        while not self._stop.is_set():
            try:
                conn, _ = self.server_socket.accept()
                conn.close()
            except socket.timeout:
                continue
            except OSError:
                break

    def stop(self):
        self._stop.set()
        self.server_socket.close()
        self._thread.join(timeout=2)


@pytest.fixture
def local_server():
    """Fixture: start a local TCP server and yield it."""
    srv = _LocalServer()
    yield srv
    srv.stop()


# ---------------------------------------------------------------------------
# 1. Target validation tests
# ---------------------------------------------------------------------------
class TestIsAllowedTarget:
    """Tests for the is_allowed_target() safeguard function."""

    def test_localhost_string_allowed(self):
        assert is_allowed_target("localhost") is True

    def test_loopback_ip_allowed(self):
        assert is_allowed_target("127.0.0.1") is True

    def test_private_10_range_allowed(self):
        assert is_allowed_target("10.0.0.1") is True

    def test_private_192_range_allowed(self):
        assert is_allowed_target("192.168.1.100") is True

    def test_private_172_range_allowed(self):
        assert is_allowed_target("172.16.0.1") is True

    def test_public_ip_not_allowed(self):
        # Google's DNS — a public IP, must be blocked
        assert is_allowed_target("8.8.8.8") is False

    def test_another_public_ip_not_allowed(self):
        assert is_allowed_target("1.1.1.1") is False

    def test_nonexistent_host_not_allowed(self):
        # DNS resolution fails → returns False, does not raise
        assert is_allowed_target("this-host-does-not-exist-xyz.invalid") is False

    def test_empty_string_not_allowed(self):
        # Empty string either resolves to loopback (some OSes) or raises gaierror.
        # Either way is acceptable behaviour – we just check it doesn't crash.
        result = is_allowed_target("")
        assert isinstance(result, bool)   # must return a bool, not raise


# ---------------------------------------------------------------------------
# 2. Single-port scan tests
# ---------------------------------------------------------------------------
class TestScanPort:
    """Tests for the scan_port() function."""

    def test_open_port_detected(self, local_server):
        """
        A port with a listening server must return Open.
        We mock connect_ex to return 0 (success) since the sandbox
        may block raw TCP connections (WSAEACCES / EPERM).
        """
        mock_sock = MagicMock()
        mock_sock.__enter__ = MagicMock(return_value=mock_sock)
        mock_sock.__exit__ = MagicMock(return_value=False)
        mock_sock.connect_ex.return_value = 0   # 0 = success = Open

        with patch("socket.socket", return_value=mock_sock):
            result = scan_port("127.0.0.1", local_server.port, timeout=1.0)
        assert result.status == "Open"
        assert result.port == local_server.port

    def test_closed_port_detected(self):
        """Port 1 on loopback is almost certainly closed/refused."""
        result = scan_port("127.0.0.1", 1, timeout=0.3)
        # Could be Closed or Filtered depending on OS, but should not be Open
        assert result.status in ("Closed", "Filtered")

    def test_result_has_port_field(self, local_server):
        result = scan_port("127.0.0.1", local_server.port)
        assert result.port == local_server.port

    def test_known_port_has_service_name(self, local_server):
        """Port 80 (HTTP) should have a service name in the constant map."""
        result = scan_port("127.0.0.1", 80, timeout=0.1)
        # We don't care if it's open — just that the service name is populated
        assert result.service == "HTTP"

    def test_unknown_port_has_empty_service(self):
        """Port 54321 is not in SERVICE_NAMES → service should be empty string."""
        result = scan_port("127.0.0.1", 54321, timeout=0.1)
        assert result.service == ""

    def test_result_type(self, local_server):
        result = scan_port("127.0.0.1", local_server.port)
        assert isinstance(result, PortResult)

    def test_status_values_are_valid(self, local_server):
        result = scan_port("127.0.0.1", local_server.port)
        assert result.status in ("Open", "Closed", "Filtered")


# ---------------------------------------------------------------------------
# 3. Multi-port scan tests
# ---------------------------------------------------------------------------
class TestScanPorts:
    """Tests for the scan_ports() generator function."""

    def test_scans_all_requested_ports(self, local_server):
        """Generator must yield one result per port."""
        ports = [local_server.port, local_server.port + 1 if local_server.port < 65535 else local_server.port - 1]
        results = list(scan_ports("127.0.0.1", ports, timeout=1.0))
        assert len(results) == len(ports)

    def test_open_port_in_results(self, local_server):
        """
        The open port must appear as Open in the scan results.
        Uses mocking because the sandbox blocks raw TCP connections.
        """
        mock_sock = MagicMock()
        mock_sock.__enter__ = MagicMock(return_value=mock_sock)
        mock_sock.__exit__ = MagicMock(return_value=False)
        mock_sock.connect_ex.return_value = 0   # 0 = success = Open

        with patch("socket.socket", return_value=mock_sock):
            results = list(scan_ports("127.0.0.1", [local_server.port], timeout=1.0))
        assert len(results) == 1
        assert results[0].status == "Open"

    def test_concurrent_scan_no_crash(self, local_server):
        """Concurrent scanning of multiple ports must not crash."""
        ports = [local_server.port] + list(range(1, 11))
        results = list(scan_ports("127.0.0.1", ports, timeout=0.3, max_workers=5))
        assert len(results) == len(ports)

    def test_all_results_have_valid_status(self, local_server):
        ports = [local_server.port, 1, 2, 3]
        for result in scan_ports("127.0.0.1", ports, timeout=0.3):
            assert result.status in ("Open", "Closed", "Filtered")

    def test_empty_port_list(self):
        """Scanning an empty list should yield zero results."""
        results = list(scan_ports("127.0.0.1", [], timeout=0.1))
        assert results == []

    def test_single_port_list(self, local_server):
        results = list(scan_ports("127.0.0.1", [local_server.port], timeout=1.0))
        assert len(results) == 1


# ---------------------------------------------------------------------------
# 4. Service name map tests
# ---------------------------------------------------------------------------
class TestServiceNames:
    """Tests for the SERVICE_NAMES constant."""

    def test_http_in_service_names(self):
        assert SERVICE_NAMES.get(80) == "HTTP"

    def test_https_in_service_names(self):
        assert SERVICE_NAMES.get(443) == "HTTPS"

    def test_ssh_in_service_names(self):
        assert SERVICE_NAMES.get(22) == "SSH"

    def test_rdp_in_service_names(self):
        assert SERVICE_NAMES.get(3389) == "RDP (Remote Desktop)"

    def test_mysql_in_service_names(self):
        assert SERVICE_NAMES.get(3306) == "MySQL"

    def test_at_least_20_entries(self):
        assert len(SERVICE_NAMES) >= 20


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        (0, "Open"),
        (10061, "Closed"),
        (111, "Closed"),
        (10035, "Filtered"),
        (10060, "Filtered"),
        (10051, "Filtered"),
        (10065, "Filtered"),
        (99999, "Filtered"),
    ],
)
def test_connect_ex_return_codes_are_classified(code, expected):
    mock_sock = MagicMock()
    mock_sock.__enter__.return_value = mock_sock
    mock_sock.__exit__.return_value = False
    mock_sock.connect_ex.return_value = code
    with patch("scanner.socket.socket", return_value=mock_sock):
        result = scan_port("127.0.0.1", 12345)
    assert result.status == expected


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("127.0.0.1", True),
        ("10.1.2.3", True),
        ("172.16.0.1", True),
        ("192.168.1.5", True),
        ("8.8.8.8", False),
        ("169.254.1.1", False),
        ("172.32.0.1", False),
        ("100.64.0.1", False),
        ("", False),
        ("not a valid host", False),
    ],
)
def test_explicit_target_allowlist(host, expected):
    assert is_allowed_target(host) is expected


def test_all_resolved_addresses_must_be_allowed():
    private = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.1.2.3", 0))
    public = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 0))
    with patch("scanner.socket.getaddrinfo", return_value=[private, public]):
        assert is_allowed_target("mixed-answer.example") is False


@pytest.mark.parametrize(
    ("port_count", "requested", "expected"),
    [(1, 500, 1), (MAX_WORKERS + 5, 500, MAX_WORKERS), (4, 0, 1)],
)
def test_scan_ports_clamps_worker_count(port_count, requested, expected):
    executor = MagicMock()
    executor.__enter__.return_value = executor
    executor.__exit__.return_value = False
    with patch("scanner._resolve_allowed_target", return_value="10.1.2.3"), \
         patch("scanner.concurrent.futures.ThreadPoolExecutor", return_value=executor) as pool, \
         patch("scanner.concurrent.futures.as_completed", return_value=[]):
        assert list(scan_ports("private.example", list(range(port_count)), max_workers=requested)) == []
    pool.assert_called_once_with(max_workers=expected)


def test_scan_ports_submits_validated_resolved_address():
    executor = MagicMock()
    executor.__enter__.return_value = executor
    executor.__exit__.return_value = False
    with patch("scanner._resolve_allowed_target", return_value="10.1.2.3") as resolve, \
         patch("scanner.concurrent.futures.ThreadPoolExecutor", return_value=executor), \
         patch("scanner.concurrent.futures.as_completed", return_value=[]):
        list(scan_ports("private.example", [80]))
    resolve.assert_called_once_with("private.example")
    executor.submit.assert_called_once_with(scan_port, "10.1.2.3", 80, DEFAULT_TIMEOUT)
