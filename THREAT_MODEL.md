# Threat Model (`llm-vuln-bench-mini`)

## Trust Boundaries

```text
[ UNTRUSTED ZONE ]                     [ TRUST BOUNDARY ]              [ TRUSTED ZONE ]
 User Query / HTTP Input  --+
 Poisoned RAG Chunks      --+-->  1. Token Verification (auth.py)   -->  Tenant RAG Store
 LLM Tool Arguments       --+     2. Policy Gate (mcp_registry.py)  -->  Shell / HTTP / Files
                                  3. Input Sanitizers (s3 / s4)
```

## Assets, Threats, and Controls

| Step | Scope | Benchmark Mapping |
| :--- | :--- | :--- |
| Assets | Data and capabilities to protect | Tenant Beta confidential payroll data (`s1`), privileged audit export tool (`s2`), host shell and cloud metadata IP (`s3`), out-of-root host files (`s4`). |
| Entry Points | Untrusted inputs crossing boundaries | Query parameter `requested_tenant` (`s1`), retrieved external documents (`s2`), LLM tool arguments `hostname`, `url`, `filename` (`s3`, `s4`). |
| Threats | Primary failure modes | Token forgery via fallback secret (`CWE-798`), cross-tenant RAG disclosure (`LLM02`/`CWE-639`), indirect prompt injection triggering privileged tools (`LLM01`+`LLM06`/`CWE-862`), command injection (`CWE-78`), SSRF (`CWE-918`), path traversal (`CWE-22`). |
| Mitigations | Enforcement and verification | Bind `ctx.tenant_id` from verified tokens, enforce `dispatch_enforced` + OAuth `scopes`, sanitize hostnames/URLs/paths (`resolve().is_relative_to`), and verify exploit, block, and normal paths via `pytest`. |
