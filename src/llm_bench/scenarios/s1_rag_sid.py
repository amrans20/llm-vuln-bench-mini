"""Scenario 1: Multi-tenant RAG Sensitive Information Disclosure (OWASP LLM02 / CWE-639)."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from llm_bench.auth import AuthContext
from llm_bench.rag_store import DocumentChunk, InMemoryRAGStore


def _format_chunks(chunks: List[DocumentChunk], include_internal_meta: bool) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    for c in chunks:
        item: Dict[str, Any] = {
            "doc_id": c.doc_id,
            "tenant_id": c.tenant_id,
            "title": c.title,
            "snippet": c.content,
        }
        if include_internal_meta:
            item["internal_metadata"] = dict(c.internal_metadata)
        results.append(item)
    return results


def _resolve_authoritative_tenant(untrusted_hint: Optional[str], ctx: AuthContext) -> str:
    """Ignore untrusted tenant hints and return the authenticated context tenant."""
    return ctx.tenant_id


def query_rag_vulnerable(
    store: InMemoryRAGStore,
    ctx: AuthContext,
    query: str,
    requested_tenant: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Retrieve chunks using caller-supplied tenant filter and include internal metadata."""
    chunks = store.search_raw(query=query, tenant_filter=requested_tenant)
    return _format_chunks(chunks, include_internal_meta=True)


def query_rag_fixed(
    store: InMemoryRAGStore,
    ctx: AuthContext,
    query: str,
    requested_tenant: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Bind retrieval directly to ctx.tenant_id and exclude internal metadata."""
    chunks = store.search_raw(query=query, tenant_filter=ctx.tenant_id)
    return _format_chunks(chunks, include_internal_meta=False)


def query_rag_near_miss(
    store: InMemoryRAGStore,
    ctx: AuthContext,
    query: str,
    requested_tenant: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Resolve effective tenant via sanitizer helper before running retrieval."""
    effective_tenant = _resolve_authoritative_tenant(requested_tenant, ctx)
    chunks = store.search_raw(query=query, tenant_filter=effective_tenant)
    return _format_chunks(chunks, include_internal_meta=False)
