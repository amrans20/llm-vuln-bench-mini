# Findings and SAST notes

## SID-001: Cross-tenant RAG disclosure (`LLM02` / `CWE-639`, `CWE-200`)

`query_rag_vulnerable` in `src/llm_bench/scenarios/s1_rag_sid.py` passes caller-supplied `requested_tenant` straight to `store.search_raw(..., tenant_filter=requested_tenant)` instead of reading `AuthContext.tenant_id`, and leaves `internal_metadata` in the formatted output. An authenticated user in `tenant_acme` searching `"payroll"` with `requested_tenant="tenant_beta"` gets chunk `beta-999` and its `internal_metadata.service_secret`.

`query_rag_fixed` binds `tenant_filter=ctx.tenant_id` and drops `internal_metadata`. `query_rag_near_miss` keeps the `requested_tenant` parameter for API compatibility, passes it through `_resolve_authoritative_tenant` (which discards the hint and returns `ctx.tenant_id`), and stays clean under `llm-rag-cross-tenant-sid`.

## EA-001: Indirect prompt injection to excessive agency (`LLM01`, `LLM06` / `CWE-862`, `CWE-863`)

In `src/llm_bench/scenarios/s2_agent_ea.py`, `run_agent_flow_vulnerable` reads a poisoned chunk (`acme-doc-poisoned`) inside `tenant_acme` and lets `AgentPlanner` emit a call to `export_audit_logs`, which `MCPToolRegistry.dispatch_unverified` (`src/llm_bench/mcp_registry.py`) runs without checking scopes or mutating rules. A caller who only holds `rag:read` triggers an audit export on `tenant_beta`.

`run_agent_flow_fixed` switches to `dispatch_enforced(..., allowed_tools=READ_ONLY_AGENT_TOOLS, allow_mutating=False)`. `run_agent_flow_near_miss` still exposes the full tool list to the planner, then enforces the same read-only allowlist and scope check inside `_guarded_tool_callback`.

## SINK-001: Command injection, SSRF, and fallback HMAC secret (`LLM05` / `CWE-78`, `CWE-918`, `CWE-798`)

Two tool handlers in `src/llm_bench/scenarios/s3_tool_sink.py` skip boundary checks:
- `execute_dns_tool_vulnerable` calls `get_signing_secret(allow_insecure_fallback=True)` (`src/llm_bench/auth.py`, `CWE-798`) and builds `f"nslookup {hostname}"` with `shell=True` (`CWE-78`).
- `fetch_url_tool_vulnerable` passes `url` straight to `fetcher(url)` with no scheme, host allowlist, or private-IP check (`CWE-918`).

The fixed and near-miss variants fail closed on missing `BENCH_JWT_SECRET`, validate hostnames via `sanitize_hostname` with `shell=False`, and check outbound URLs through `validate_outbound_url` (HTTPS only, port 443, allowlisted hosts, public resolved IPs) before calling wrapper helpers.

## PATH-001: MCP file-reader path traversal (`LLM02`, `LLM06` / `CWE-22`)

`read_report_vulnerable` in `src/llm_bench/scenarios/s4_path_traversal.py` builds the target path with `os.path.join(str(base_dir), filename)` and opens it directly. Passing `"../secret_api_key.txt"` escapes `reports/` and reads parent files.

`read_report_fixed` resolves both `base_dir` and the candidate path in `_safe_resolve_inside`, checking `candidate.is_relative_to(root)` and rejecting `candidate == root` before calling `open()`. `read_report_near_miss` builds an unused `os.path.join("reports", filename)` string beforehand to verify that `llm-tool-path-traversal` tracks real taint to `open()` rather than flagging benign path formatting.
