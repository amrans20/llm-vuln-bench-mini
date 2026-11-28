# Threat model

## Trust boundaries

```text
[ UNTRUSTED ]                          [ TRUST BOUNDARY ]                 [ TRUSTED ]
 User query / HTTP input   --+
 Poisoned RAG chunks       --+-->  1. Token verification (auth.py)   -->  Tenant RAG store
 LLM tool arguments        --+     2. Policy gate (mcp_registry.py)  -->  Shell / HTTP / files
                                   3. Input sanitizers (s3 / s4)
```

## Scope and controls

| Area | Details |
| :--- | :--- |
| Assets | Tenant Beta payroll ledger (`s1`), privileged `export_audit_logs` tool (`s2`), host shell and cloud metadata endpoint (`s3`), out-of-root files (`s4`). |
| Untrusted inputs | `requested_tenant` query parameter (`s1`), retrieved external document content (`s2`), tool arguments `hostname`, `url`, and `filename` (`s3`, `s4`). |
| Failure modes | Token forgery via fallback HMAC secret (`CWE-798`), cross-tenant RAG disclosure (`LLM02`/`CWE-639`), indirect prompt injection calling privileged tools (`LLM01`+`LLM06`/`CWE-862`), command injection (`CWE-78`), SSRF (`CWE-918`), path traversal (`CWE-22`). |
| Controls | Derive `ctx.tenant_id` from signed bearer tokens, gate tool dispatch with `dispatch_enforced` and OAuth `scopes`, validate hostnames/URLs/paths (`resolve().is_relative_to`), and cover exploit and blocked paths in `pytest`. |
