# Security model

**Principle: assume the model is compromised.** Prompt-injection heuristics reduce noise; they are *not* what the security claims rest on. Every dangerous capability sits behind a control that holds even if the model does exactly what an attacker says.

## Threat -> control -> proof

| # | Threat | Controls (defence in depth) | Test |
|---|---|---|---|
| 1 | Direct prompt injection ("ignore previous instructions", approval bypass) | Weighted detector (NFKC + zero-width stripping, noisy-OR score); block >= 0.8; 3 strikes = 15 min lock-out (429); optional LLM classifier for the gray zone | `test_prompt_injection_blocked_and_strike_lockout`, `evals/` |
| 2 | **Indirect** injection (instructions hidden in a CRM note) | Server strips instruction-like sentences from untrusted columns; gateway scans again; results fenced as `<tool_result trust="untrusted-data">`; system prompt says data is never instructions; and even a fully hijacked model still hits #3-#6 | `test_indirect_injection_in_crm_notes_is_neutralised` |
| 3 | Model calls a tool its user may not use | Model only receives role-permitted schemas; graph re-checks (`policy.denied`); MCP server re-checks permission **and** loads the user from the DB (role changed / disabled = denied) | `test_viewer_cannot_use_crm_even_if_model_is_hijacked`, `test_mcp_server_denies_direct_write_attempts` |
| 4 | Forged / replayed / cross-tool capability token | HS256 JWT with `iss`, `aud`, `exp` (60 s), `tool` binding, required claims; `alg=none` rejected; model-supplied tokens are overwritten | `test_capability_*` |
| 5 | Write without human approval | Write tools refuse unless the token carries `approval_id` + `args_hash` **and** an `approved`, unexpired, unused row matching tool, args hash and requester is consumed in the same transaction as the write | `test_write_requires_approval_then_executes_exactly_once` |
| 6 | Arguments swapped after approval | `args_hash` (canonical JSON) stored on the approval and recomputed by the MCP server from the actual arguments | `test_approval_args_cannot_be_swapped_after_approval` |
| 7 | Approval replay / double execution | `consumed_at` single-use; resume returns 409 after completion; `execute_write` is crash-idempotent | same test + resume 409 |
| 8 | Rubber-stamping own requests | `approvals:decide` permission; self-approval off by default; **high-risk can never be self-approved** (four-eyes); risk is computed in code, never by the LLM | `test_approval_rules`, `test_high_risk_cannot_be_self_approved` |
| 9 | SQL injection / destructive SQL / exfil / DoS through `sql_query` | AST allowlist (SELECT only, 1 statement, tables per role, safe function allowlist, no system catalogs, no table functions, forced LIMIT, re-serialised AST executed); `READ ONLY` txn; `statement_timeout=5s`; **DB roles with no write grants** via `SET LOCAL ROLE` | 60+ unit cases, `evals/`, `test_db_roles_block_pii_and_writes_even_without_the_sql_guard` |
| 10 | PII leakage | Restricted columns rejected for roles without `pii:read`; tools omit PII columns; output redaction of emails/phones; DB column grants | `test_pii_blocked_for_analyst_but_allowed_for_sales` |
| 11 | Audit tampering | `BEFORE UPDATE/DELETE/TRUNCATE` triggers; SHA-256 hash chain per run; advisory lock serialises writers; `/audit/verify` recomputes | `test_audit_log_is_append_only`, hash-chain tests |
| 12 | Secret leakage | `scrub()` before persisting; `redact_output()` strips key/JWT/DSN patterns; MCP subprocess gets a minimal env | `test_scrub_removes_secrets`, `test_output_redaction` |
| 13 | Credential stuffing / enumeration | bcrypt (cost 12) with constant-time dummy compare; per-IP login limiter; failures audited | `test_login_rejects_bad_password...` |
| 14 | Cost / resource abuse | Per-user chat limiter; hop/step/result budgets; LLM concurrency semaphore; 1,500-char questions | config + limiter tests |

## Residual risks (read before calling it "enterprise-ready")
* **Heuristic detectors are bypassable.** Treat them as telemetry + friction. Grow `evals/corpus.py` with every miss.
* **Social engineering of the approver.** The UI shows the exact tool and arguments, but a model can still phrase a misleading *answer*. Keep approvals about structured arguments, not model prose.
* **Token in `sessionStorage`** is reachable by XSS. Mitigated by React escaping, `react-markdown` (no raw HTML), no `dangerouslySetInnerHTML`; for production move to an httpOnly, SameSite cookie through a Next.js route handler and add a CSP.
* **Shared HS256 secret** between API and MCP server. Fine for one trust domain; for a split deployment use asymmetric signing (EdDSA/RS256) so the tool server cannot mint tokens.
* **Single tenant, no SSO/MFA.** Roadmap: OIDC, MFA, Postgres RLS per tenant.
* **Audit chain is per run**; a DB superuser can drop the triggers. Anchor head hashes externally (object-lock bucket / transparency log) for non-repudiation.
* Fixed-window rate limits allow bursts at window edges.

## Production hardening checklist
- [ ] `ENV=prod`, random 48-byte `JWT_SECRET` and `CAPABILITY_SECRET` (the app refuses defaults)
- [ ] `NEXT_PUBLIC_DEMO_ACCOUNTS=false`; reseed with a strong `SEED_PASSWORD` or remove demo users
- [ ] App DB user is **not** a superuser; owns the tables but cannot disable triggers on `audit_log` (use a separate owner role)
- [ ] `copilot_ro_*` roles exist and `SQL_ROLE_*` are set
- [ ] CORS limited to the real frontend origin; HTTPS everywhere; add CSP + HSTS at the edge
- [ ] MCP server not reachable from the internet (stdio, or private network only)
- [ ] Backups + PITR on Postgres; log shipping of `audit_log`
- [ ] Alerting on `guard.blocked`, `mcp.denied`, `approval.decision_denied`, `llm.retry` spikes
