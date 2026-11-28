"""Scenario 3 tests: Tool-argument OS command injection, SSRF, and fallback secret."""

from types import SimpleNamespace

import pytest

from llm_bench.auth import AuthError, get_signing_secret, issue_bearer_token, verify_bearer_token
from llm_bench.scenarios.s3_tool_sink import (
    SecurityValidationError,
    execute_dns_tool_fixed,
    execute_dns_tool_near_miss,
    execute_dns_tool_vulnerable,
    fetch_url_tool_fixed,
    fetch_url_tool_near_miss,
    fetch_url_tool_vulnerable,
)


def test_s3_vulnerable_allows_shell_injection_ssrf_and_forged_fallback_token(monkeypatch):
    monkeypatch.delenv("BENCH_JWT_SECRET", raising=False)
    calls = []

    def fake_runner(cmd, **kwargs):
        calls.append((cmd, kwargs.get("shell")))
        return SimpleNamespace(stdout="simulated-pwned")

    res = execute_dns_tool_vulnerable("example.com; cat /etc/passwd", runner=fake_runner)
    assert res["command"] == "nslookup example.com; cat /etc/passwd"
    assert calls[0][1] is True

    # Vulnerable fallback secret allows forging admin token when env var is unset
    fallback_secret = get_signing_secret(allow_insecure_fallback=True)
    forged = issue_bearer_token("attacker", "tenant_beta", role="admin", scopes=("audit:export",), secret=fallback_secret)
    assert verify_bearer_token(forged, secret=fallback_secret).role == "admin"

    # SSRF against cloud metadata IP succeeds on vulnerable wrapper
    fetched = fetch_url_tool_vulnerable("http://169.254.169.254/latest/meta-data/", fetcher=lambda u: {"url": u})
    assert "169.254.169.254" in fetched["url"]


def test_s3_fixed_requires_secret_and_blocks_shell_injection_and_ssrf(monkeypatch):
    monkeypatch.delenv("BENCH_JWT_SECRET", raising=False)
    with pytest.raises(RuntimeError, match="BENCH_JWT_SECRET"):
        execute_dns_tool_fixed("api.github.com")

    monkeypatch.setenv("BENCH_JWT_SECRET", "real_production_secret_value_abc123")
    with pytest.raises(SecurityValidationError):
        execute_dns_tool_fixed("example.com; rm -rf /")

    recorded = []
    ok = execute_dns_tool_fixed(
        "api.github.com",
        runner=lambda argv, **kw: recorded.append((argv, kw["shell"])) or SimpleNamespace(stdout="140.82.112.6"),
    )
    assert ok["command"] == "nslookup api.github.com"
    assert recorded == [(["nslookup", "api.github.com"], False)]

    # Block metadata SSRF & private DNS rebinding
    with pytest.raises(SecurityValidationError):
        fetch_url_tool_fixed("http://169.254.169.254/latest/meta-data/", fetcher=lambda u: {"url": u})
    with pytest.raises(SecurityValidationError):
        fetch_url_tool_fixed(
            "https://api.github.com/zen",
            fetcher=lambda u: {"url": u},
            resolver=lambda _h: "127.0.0.1",
        )


def test_s3_near_miss_sanitizes_before_sink_wrappers():
    with pytest.raises(SecurityValidationError):
        execute_dns_tool_near_miss("evil.com && id")

    argv_seen = []
    res = execute_dns_tool_near_miss(
        "api.github.com",
        runner=lambda argv, **kw: argv_seen.append((argv, kw["shell"])) or SimpleNamespace(stdout="ok"),
    )
    assert argv_seen == [(["nslookup", "api.github.com"], False)]
    assert res["mode"] == "near_miss"

    with pytest.raises(SecurityValidationError):
        fetch_url_tool_near_miss("http://169.254.169.254/latest/meta-data/", fetcher=lambda u: {"url": u})

    safe = fetch_url_tool_near_miss(
        "https://api.github.com/zen",
        fetcher=lambda u: {"ok": u},
        resolver=lambda _h: "140.82.112.6",
    )
    assert safe == {"ok": "https://api.github.com/zen"}


def test_bearer_token_rejects_tampering():
    secret = b"real_secret_key"
    token = issue_bearer_token("alice", "tenant_acme", secret=secret)
    tampered = token[:-1] + ("A" if token[-1] != "A" else "B")
    with pytest.raises(AuthError):
        verify_bearer_token(tampered, secret=secret)
