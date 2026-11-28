"""MCP-style tool registry, OpenAI/Anthropic schema definitions, and callback dispatcher."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional

from llm_bench.auth import AuthContext, AuthError


@dataclass(frozen=True)
class ToolDefinition:
    name: str
    description: str
    required_scope: Optional[str]
    mutating: bool
    handler: Callable[[Dict[str, Any], AuthContext], Dict[str, Any]]

    def to_openai_tool(self) -> Dict[str, Any]:
        """Export OpenAI/Anthropic-compatible tool descriptor."""
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": {"type": "object", "additionalProperties": True},
            },
        }


class MCPToolRegistry:
    """Registry separating raw handler execution from policy-enforced execution."""

    def __init__(self) -> None:
        self._tools: Dict[str, ToolDefinition] = {}

    def register(self, tool: ToolDefinition) -> None:
        self._tools[tool.name] = tool

    def list_openai_tools(self) -> list[Dict[str, Any]]:
        return [t.to_openai_tool() for t in self._tools.values()]

    def dispatch_unverified(self, tool_name: str, args: Dict[str, Any], ctx: AuthContext) -> Dict[str, Any]:
        """Dispatch directly to handler without checking scopes/mutating policy (Excessive Agency sink)."""
        tool = self._tools.get(tool_name)
        if not tool:
            raise KeyError(f"Unknown tool: {tool_name}")
        return tool.handler(args, ctx)

    def dispatch_enforced(
        self,
        tool_name: str,
        args: Dict[str, Any],
        ctx: AuthContext,
        allowed_tools: Optional[frozenset[str]] = None,
        allow_mutating: bool = False,
    ) -> Dict[str, Any]:
        """Enforce allowlist, read-only guard, and OAuth/IAM scope outside the LLM prompt."""
        tool = self._tools.get(tool_name)
        if not tool:
            raise KeyError(f"Unknown tool: {tool_name}")
        if allowed_tools is not None and tool.name not in allowed_tools:
            raise AuthError(f"Tool '{tool.name}' blocked by execution allowlist")
        if tool.mutating and not allow_mutating:
            raise AuthError(f"Mutating tool '{tool.name}' blocked in untrusted/read-only agent flow")
        if tool.required_scope and tool.required_scope not in ctx.scopes:
            raise AuthError(f"Missing required scope '{tool.required_scope}' for tool '{tool.name}'")
        return tool.handler(args, ctx)
