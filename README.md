# llm-vuln-bench-mini

Minimal Python GenAI security benchmark comparing **Vulnerable**, **Fixed**, and **Near-Miss** variants across RAG, MCP-style tool registries, and OS/network/file sinks. Includes custom Semgrep taint rules, a SARIF v2.1.0 report, and deterministic `pytest` tests.

## Scenarios Covered

| Scenario | Vulnerable vs. Fixed vs. Near-Miss | OWASP LLM | CWE |
| :--- | :--- | :--- | :--- |
| 1. Multi-Tenant RAG SID ([`s1_rag_sid.py`](src/llm_bench/scenarios/s1_rag_sid.py)) | User-supplied `requested_tenant` vs. verified `ctx.tenant_id` vs. `_resolve_authoritative_tenant` wrapper | `LLM02` | `CWE-639`, `CWE-200` |
| 2. Indirect Injection & Excessive Agency ([`s2_agent_ea.py`](src/llm_bench/scenarios/s2_agent_ea.py)) | Poisoned RAG chunk calling `dispatch_unverified` vs. `dispatch_enforced` allowlist + OAuth scope vs. guarded callback wrapper | `LLM01`, `LLM06` | `CWE-862`, `CWE-863` |
| 3. Tool Sink Injection, SSRF & Secret Fallback ([`s3_tool_sink.py`](src/llm_bench/scenarios/s3_tool_sink.py), [`auth.py`](src/llm_bench/auth.py)) | `shell=True`, arbitrary fetch, fallback secret vs. `sanitize_hostname`, `validate_outbound_url`, fail-closed secret vs. sanitizer wrappers | `LLM05` | `CWE-78`, `CWE-918`, `CWE-798` |
| 4. MCP File-Reader Path Traversal ([`s4_path_traversal.py`](src/llm_bench/scenarios/s4_path_traversal.py)) | `os.path.join` traversal vs. `_safe_resolve_inside` containment vs. unused debug path string | `LLM02`, `LLM06` | `CWE-22` |

## Usage

Run the deterministic test suite:
```bash
pytest -v
```

Run custom Semgrep taint rules (requires `semgrep` CLI):
```bash
semgrep --config semgrep/llm_security_rules.yml src/
```

The rules target only the `*_vulnerable` functions and pass cleanly on both `*_fixed` and `*_near_miss` variants.
