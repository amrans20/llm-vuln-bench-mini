# llm-vuln-bench-mini

Small Python GenAI security benchmark comparing vulnerable, fixed, and near-miss patterns across RAG retrieval, tool registries, and OS/network/file sinks. Comes with Semgrep taint rules, a SARIF v2.1.0 baseline, and a pytest suite.

## Scenarios covered

| Scenario | Vulnerable vs. fixed vs. near-miss | OWASP LLM | CWE |
| :--- | :--- | :--- | :--- |
| 1. Multi-tenant RAG SID ([`s1_rag_sid.py`](src/llm_bench/scenarios/s1_rag_sid.py)) | User-supplied `requested_tenant` vs. verified `ctx.tenant_id` vs. `_resolve_authoritative_tenant` wrapper | `LLM02` | `CWE-639`, `CWE-200` |
| 2. Indirect injection and excessive agency ([`s2_agent_ea.py`](src/llm_bench/scenarios/s2_agent_ea.py)) | Poisoned RAG chunk calling `dispatch_unverified` vs. `dispatch_enforced` allowlist + OAuth scope vs. guarded callback wrapper | `LLM01`, `LLM06` | `CWE-862`, `CWE-863` |
| 3. Tool sink injection, SSRF, and secret fallback ([`s3_tool_sink.py`](src/llm_bench/scenarios/s3_tool_sink.py), [`auth.py`](src/llm_bench/auth.py)) | `shell=True`, arbitrary fetch, fallback secret vs. `sanitize_hostname`, `validate_outbound_url`, fail-closed secret vs. sanitizer wrappers | `LLM05` | `CWE-78`, `CWE-918`, `CWE-798` |
| 4. MCP file-reader path traversal ([`s4_path_traversal.py`](src/llm_bench/scenarios/s4_path_traversal.py)) | `os.path.join` traversal vs. `_safe_resolve_inside` containment vs. unused debug path string | `LLM02`, `LLM06` | `CWE-22` |

## Usage

Run the test suite:
```bash
pytest -v
```

Run the Semgrep rules (requires `semgrep` CLI):
```bash
semgrep --config semgrep/llm_security_rules.yml src/
```

The rules target only the `*_vulnerable` functions and are meant to pass on `*_fixed` and `*_near_miss`.
