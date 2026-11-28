# Security Findings & SAST Evaluation Notes

## Finding 1: Cross-Tenant RAG Sensitive Information Disclosure (SID)
- **ID:** `SID-001` | **OWASP:** `LLM02` | **CWE:** `CWE-639`, `CWE-200`
- **Affected Symbol:** `src/llm_bench/scenarios/s1_rag_sid.py` (`query_rag_vulnerable`)
- **Flow:** Caller-supplied `requested_tenant` passes into `store.search_raw(..., tenant_filter=requested_tenant)` while ignoring authenticated `AuthContext.tenant_id`, and `_format_chunks` includes `internal_metadata`.
- **Exploit PoC:** An authenticated user in `tenant_acme` queries `"payroll"` with `requested_tenant="tenant_beta"` and receives chunk `beta-999` along with `internal_metadata.service_secret`.
- **Remediation (`query_rag_fixed`):** Bind `tenant_filter=ctx.tenant_id` from the verified bearer token and set `include_internal_meta=False`.
- **Near-Miss Verification (`query_rag_near_miss`):** Accepts `requested_tenant` and resolves the effective tenant via `_resolve_authoritative_tenant`, which discards the hint and returns `ctx.tenant_id`. Safe at runtime and excluded by `llm-rag-cross-tenant-sid`.

## Finding 2: Indirect Prompt Injection to Excessive Agency (EA)
- **ID:** `EA-001` | **OWASP:** `LLM01`, `LLM06` | **CWE:** `CWE-862`, `CWE-863`
- **Affected Symbol:** `src/llm_bench/scenarios/s2_agent_ea.py` (`run_agent_flow_vulnerable`) / `src/llm_bench/mcp_registry.py` (`dispatch_unverified`)
- **Flow:** Poisoned chunk `acme-doc-poisoned` inside `tenant_acme` induces `AgentPlanner` to plan `export_audit_logs`, which `dispatch_unverified` executes without checking allowlists or `ctx.scopes`.
- **Exploit PoC:** A low-privilege user holding only `rag:read` asks to summarize a ticket and triggers a cross-tenant audit export.
- **Remediation (`run_agent_flow_fixed`):** Route execution through `dispatch_enforced(..., allowed_tools=READ_ONLY_AGENT_TOOLS, allow_mutating=False)`.
- **Near-Miss Verification (`run_agent_flow_near_miss`):** Supplies the full tool catalog to the planner while gating execution inside `_guarded_tool_callback` (`dispatch_enforced`).

## Finding 3: Tool Sink Command Injection, SSRF, and Secret Fallback
- **ID:** `SINK-001` | **OWASP:** `LLM05` | **CWE:** `CWE-78`, `CWE-918`, `CWE-798`
- **Affected Symbols:** `src/llm_bench/scenarios/s3_tool_sink.py`, `src/llm_bench/auth.py` (`get_signing_secret`)
- **Control Gaps:**
  1. `execute_dns_tool_vulnerable` permits `get_signing_secret(allow_insecure_fallback=True)` (`CWE-798`) and executes `f"nslookup {hostname}"` with `shell=True` (`CWE-78`).
  2. `fetch_url_tool_vulnerable` invokes `fetcher(url)` with no scheme, host allowlist, or private-IP checks (`CWE-918`).
- **Remediation:** Fail closed in `get_signing_secret(allow_insecure_fallback=False)`, validate hostnames with `sanitize_hostname` + `shell=False`, and enforce HTTPS + public-IP allowlisting via `validate_outbound_url`.
- **Near-Miss Verification:** `execute_dns_tool_near_miss` and `fetch_url_tool_near_miss` call sink helpers only after passing through `sanitize_hostname` and `validate_outbound_url`.

## Finding 4: MCP File-Reader Path Traversal
- **ID:** `PATH-001` | **OWASP:** `LLM02`, `LLM06` | **CWE:** `CWE-22`
- **Affected Symbol:** `src/llm_bench/scenarios/s4_path_traversal.py` (`read_report_vulnerable`)
- **Flow:** Joins caller/model-supplied `filename` directly into `os.path.join(str(base_dir), filename)` and opens the resulting path with no containment verification.
- **Exploit PoC:** Requesting `"../secret_api_key.txt"` escapes the `reports/` directory and returns sensitive host files.
- **Remediation (`read_report_fixed`):** Canonicalize both `base_dir` and target path via `_safe_resolve_inside`, verify `candidate.is_relative_to(root)`, and reject `candidate == root`.
- **Near-Miss Verification (`read_report_near_miss`):** Builds an unused display string with `os.path.join("reports", filename)` before invoking `_safe_resolve_inside`, distinguishing real sinks from benign formatting.
