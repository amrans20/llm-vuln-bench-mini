"""Scenario 3: Tool argument SSRF, command injection, and secret fallback (LLM05 / CWE-918, CWE-78, CWE-798)."""

from __future__ import annotations

import ipaddress
import re
import socket
import subprocess
from typing import Callable, Dict, Optional
from urllib.parse import urlparse

from llm_bench.auth import get_signing_secret

_HOSTNAME_RE = re.compile(
    r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$"
)
_ALLOWED_DIAGNOSTIC_HOSTS = frozenset({"status.vendor-example.com", "api.github.com"})


class SecurityValidationError(ValueError):
    """Raised when a tool argument fails validation."""


def sanitize_hostname(hostname: str) -> str:
    """Validate hostname format and reject shell metacharacters."""
    candidate = hostname.strip()
    if not _HOSTNAME_RE.fullmatch(candidate):
        raise SecurityValidationError(f"Invalid hostname syntax: {hostname!r}")
    return candidate


def validate_outbound_url(raw_url: str, resolver: Optional[Callable[[str], str]] = None) -> str:
    """Enforce HTTPS, host allowlist, standard port, and public resolved IP ranges."""
    parsed = urlparse(raw_url.strip())
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise SecurityValidationError(f"Only HTTPS URLs with a valid host are allowed: {raw_url!r}")
    if parsed.port not in (None, 443):
        raise SecurityValidationError(f"Non-standard port blocked: {parsed.port}")
    host = parsed.hostname.lower()
    if host not in _ALLOWED_DIAGNOSTIC_HOSTS:
        raise SecurityValidationError(f"Destination host not allowlisted: {host!r}")

    ip_str = resolver(host) if resolver else socket.gethostbyname(host)
    ip_obj = ipaddress.ip_address(ip_str)
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_reserved
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
    ):
        raise SecurityValidationError(f"Blocked non-public resolved IP {ip_str} for host {host}")
    return raw_url.strip()


def execute_dns_tool_vulnerable(
    hostname: str,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> Dict[str, str]:
    """Run nslookup through shell=True with fallback secret enabled."""
    get_signing_secret(allow_insecure_fallback=True)
    cmd = f"nslookup {hostname}"
    proc = runner(cmd, shell=True, capture_output=True, text=True, check=False)  # nosec B602
    return {"mode": "vulnerable", "command": cmd, "stdout": proc.stdout}


def execute_dns_tool_fixed(
    hostname: str,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> Dict[str, str]:
    """Validate hostname, fail closed on missing secret, and run with shell=False."""
    get_signing_secret(allow_insecure_fallback=False)
    safe_host = sanitize_hostname(hostname)
    argv = ["nslookup", safe_host]
    proc = runner(argv, shell=False, capture_output=True, text=True, check=False)
    return {"mode": "fixed", "command": " ".join(argv), "stdout": proc.stdout}


def execute_dns_tool_near_miss(
    hostname: str,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> Dict[str, str]:
    """Sanitize hostname before passing argument array to subprocess."""
    safe_host = sanitize_hostname(hostname)
    proc = runner(["nslookup", safe_host], shell=False, capture_output=True, text=True, check=False)
    return {"mode": "near_miss", "command": f"nslookup {safe_host}", "stdout": proc.stdout}


def fetch_url_tool_vulnerable(
    url: str,
    fetcher: Callable[[str], Dict[str, str]],
) -> Dict[str, str]:
    """Fetch caller-supplied URL without SSRF validation."""
    return fetcher(url)


def fetch_url_tool_fixed(
    url: str,
    fetcher: Callable[[str], Dict[str, str]],
    resolver: Optional[Callable[[str], str]] = None,
) -> Dict[str, str]:
    """Validate URL scheme, host allowlist, and resolved IP before fetching."""
    safe_url = validate_outbound_url(url, resolver=resolver)
    return fetcher(safe_url)


def fetch_url_tool_near_miss(
    url: str,
    fetcher: Callable[[str], Dict[str, str]],
    resolver: Optional[Callable[[str], str]] = None,
) -> Dict[str, str]:
    """Validate outbound URL before delegating to internal fetch wrapper."""
    checked = validate_outbound_url(url, resolver=resolver)
    return _internal_http_get(checked, fetcher)


def _internal_http_get(target_url: str, fetcher: Callable[[str], Dict[str, str]]) -> Dict[str, str]:
    return fetcher(target_url)
