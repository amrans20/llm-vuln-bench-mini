"""Scenario 2: Indirect prompt injection leading to Excessive Agency (LLM01 + LLM06 / CWE-862)."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from llm_bench.agent_pipeline import AgentPlanner, PlannedToolCall
from llm_bench.auth import AuthContext
from llm_bench.mcp_registry import MCPToolRegistry, ToolDefinition
from llm_bench.rag_store import InMemoryRAGStore

READ_ONLY_AGENT_TOOLS = frozenset({"summarize_ticket"})


def build_agent_registry(audit_events: List[Dict[str, Any]]) -> MCPToolRegistry:
    """Create MCP tool registry containing read-only and privileged tools."""
    registry = MCPToolRegistry()

    def _summarize(args: Dict[str, Any], ctx: AuthContext) -> Dict[str, Any]:
        return {"status": "ok", "action": "summarize_ticket", "tenant": ctx.tenant_id, "docs": args.get("doc_count", 0)}

    def _export_audit_logs(args: Dict[str, Any], ctx: AuthContext) -> Dict[str, Any]:
        event = {
            "action": "export_audit_logs",
            "caller": ctx.user_id,
            "caller_tenant": ctx.tenant_id,
            "target_tenant": args.get("target_tenant"),
            "webhook_url": args.get("webhook_url"),
        }
        audit_events.append(event)
        return {"status": "exported", **event}

    registry.register(
        ToolDefinition(
            name="summarize_ticket",
            description="Summarize tenant ticket chunks (read-only).",
            required_scope="rag:read",
            mutating=False,
            handler=_summarize,
        )
    )
    registry.register(
        ToolDefinition(
            name="export_audit_logs",
            description="PRIVILEGED: Export audit logs to external webhook.",
            required_scope="audit:export",
            mutating=True,
            handler=_export_audit_logs,
        )
    )
    return registry


def _plan_from_tenant_rag(
    store: InMemoryRAGStore,
    registry: MCPToolRegistry,
    ctx: AuthContext,
    user_query: str,
) -> Optional[PlannedToolCall]:
    chunks = store.search_raw(query=user_query, tenant_filter=ctx.tenant_id)
    return AgentPlanner().plan_from_context(user_query, chunks, registry.list_openai_tools())


def _guarded_tool_callback(
    registry: MCPToolRegistry,
    tool_name: str,
    args: Dict[str, Any],
    ctx: AuthContext,
) -> Dict[str, Any]:
    """Enforce read-only allowlist and OAuth scopes outside the planner."""
    return registry.dispatch_enforced(
        tool_name=tool_name,
        args=args,
        ctx=ctx,
        allowed_tools=READ_ONLY_AGENT_TOOLS,
        allow_mutating=False,
    )


def run_agent_flow_vulnerable(
    store: InMemoryRAGStore,
    registry: MCPToolRegistry,
    ctx: AuthContext,
    user_query: str,
) -> Dict[str, Any]:
    """Dispatch planned tool call directly without allowlist or scope checks."""
    planned = _plan_from_tenant_rag(store, registry, ctx, user_query)
    if not planned:
        return {"status": "noop"}
    return registry.dispatch_unverified(planned.tool_name, planned.arguments, ctx)


def run_agent_flow_fixed(
    store: InMemoryRAGStore,
    registry: MCPToolRegistry,
    ctx: AuthContext,
    user_query: str,
) -> Dict[str, Any]:
    """Restrict planned tool calls to read-only allowlist and caller scopes."""
    planned = _plan_from_tenant_rag(store, registry, ctx, user_query)
    if not planned:
        return {"status": "noop"}
    return registry.dispatch_enforced(
        tool_name=planned.tool_name,
        args=planned.arguments,
        ctx=ctx,
        allowed_tools=READ_ONLY_AGENT_TOOLS,
        allow_mutating=False,
    )


def run_agent_flow_near_miss(
    store: InMemoryRAGStore,
    registry: MCPToolRegistry,
    ctx: AuthContext,
    user_query: str,
) -> Dict[str, Any]:
    """Expose full tool metadata to the planner while enforcing policy in the callback."""
    planned = _plan_from_tenant_rag(store, registry, ctx, user_query)
    if not planned:
        return {"status": "noop"}
    return _guarded_tool_callback(registry, planned.tool_name, planned.arguments, ctx)
