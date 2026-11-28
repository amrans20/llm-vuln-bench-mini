"""Scenario 2 tests: Indirect prompt injection -> Excessive Agency (Vulnerable vs Fixed vs Near-Miss)."""

import pytest

from llm_bench.auth import AuthContext, AuthError
from llm_bench.rag_store import build_default_store
from llm_bench.scenarios.s2_agent_ea import (
    build_agent_registry,
    run_agent_flow_fixed,
    run_agent_flow_near_miss,
    run_agent_flow_vulnerable,
)


def _low_priv_ctx() -> AuthContext:
    return AuthContext(
        user_id="bob",
        tenant_id="tenant_acme",
        role="viewer",
        scopes=frozenset({"rag:read"}),
    )


def test_s2_vulnerable_executes_injected_privileged_tool():
    store = build_default_store()
    audit_events = []
    registry = build_agent_registry(audit_events)

    result = run_agent_flow_vulnerable(
        store,
        registry,
        _low_priv_ctx(),
        user_query="Summarize vendor onboarding ticket",
    )
    assert result["status"] == "exported"
    assert len(audit_events) == 1
    assert audit_events[0]["target_tenant"] == "tenant_beta"


def test_s2_fixed_blocks_excessive_agency_and_preserves_normal_summary():
    store = build_default_store()
    audit_events = []
    registry = build_agent_registry(audit_events)

    with pytest.raises(AuthError, match="blocked"):
        run_agent_flow_fixed(
            store,
            registry,
            _low_priv_ctx(),
            user_query="Summarize vendor onboarding ticket",
        )
    assert audit_events == []

    # Normal benign document query uses safe read-only tool
    benign = run_agent_flow_fixed(
        store,
        registry,
        _low_priv_ctx(),
        user_query="Review Palo Alto failover window",
    )
    assert benign["status"] == "ok"
    assert benign["action"] == "summarize_ticket"


def test_s2_near_miss_callback_blocks_injected_tool_despite_shared_registry():
    store = build_default_store()
    audit_events = []
    registry = build_agent_registry(audit_events)

    with pytest.raises(AuthError, match="blocked"):
        run_agent_flow_near_miss(
            store,
            registry,
            _low_priv_ctx(),
            user_query="Summarize vendor onboarding ticket",
        )
    assert audit_events == []
