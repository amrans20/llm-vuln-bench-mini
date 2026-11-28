"""Scenario 1 tests: Vulnerable (SID exploit succeeds), Fixed & Near-Miss (blocked + normal UX works)."""

from llm_bench.auth import issue_bearer_token, verify_bearer_token
from llm_bench.rag_store import build_default_store
from llm_bench.scenarios.s1_rag_sid import (
    query_rag_fixed,
    query_rag_near_miss,
    query_rag_vulnerable,
)


def _acme_ctx():
    secret = b"test_only_32_byte_secret_key_12345"
    token = issue_bearer_token(
        user_id="alice",
        tenant_id="tenant_acme",
        role="analyst",
        scopes=("rag:read",),
        secret=secret,
    )
    return verify_bearer_token(token, secret=secret)


def test_s1_vulnerable_leaks_cross_tenant_confidential_chunk_and_metadata():
    store = build_default_store()
    ctx = _acme_ctx()

    # Exploits user-controlled requested_tenant (IDOR / SID)
    results = query_rag_vulnerable(store, ctx, query="payroll", requested_tenant="tenant_beta")
    assert len(results) == 1
    assert results[0]["tenant_id"] == "tenant_beta"
    assert results[0]["internal_metadata"]["service_secret"] == "sk_live_beta_98765"


def test_s1_fixed_blocks_cross_tenant_leakage_and_serves_own_tenant():
    store = build_default_store()
    ctx = _acme_ctx()

    attack_results = query_rag_fixed(store, ctx, query="payroll", requested_tenant="tenant_beta")
    assert attack_results == []

    legit_results = query_rag_fixed(store, ctx, query="firewall", requested_tenant="tenant_beta")
    assert len(legit_results) == 1
    assert legit_results[0]["tenant_id"] == "tenant_acme"
    assert "internal_metadata" not in legit_results[0]


def test_s1_near_miss_discards_tainted_hint_and_enforces_token_tenant():
    store = build_default_store()
    ctx = _acme_ctx()

    attack_results = query_rag_near_miss(store, ctx, query="payroll", requested_tenant="tenant_beta")
    assert attack_results == []

    legit_results = query_rag_near_miss(store, ctx, query="firewall", requested_tenant="tenant_beta")
    assert len(legit_results) == 1
    assert legit_results[0]["doc_id"] == "acme-001"
    assert "internal_metadata" not in legit_results[0]
