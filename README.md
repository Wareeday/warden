# Warden: Enterprise MCP Multi-Agent Copilot

A production-style **agentic AI system** that answers business questions and proposes changes over **SQL + CRM + ERP** data through the **Model Context Protocol (MCP)**, with the controls enterprises actually ask about: **RBAC, human-in-the-loop approval for every write, SQL / prompt-injection guardrails, and a tamper-evident streaming audit trail.**

```
Next.js (Vercel) ──SSE──► FastAPI (Render / HF Spaces) ──► LangGraph supervisor + specialist agents
                                   │                              │  (Groq: gpt-oss-120b / 20b)
                      JWT login + RBAC                            ▼
                      rate limits (Upstash Redis)         MCP client ──stdio/HTTP──► MCP server (11 tools)
                                   │                                                   │ re-verifies everything
                                   ▼                                                   ▼
                     Neon / Supabase Postgres  ◄──────────────────────────  SQL guard · read-only txn · DB roles
                     data · approvals · audit_log (append-only, hash-chained) · LangGraph checkpoints
```

> **Read this first: two things changed since the "Llama-3.3-70B on Groq" idea.**
> 1. Several sources I checked (including Groq's deprecations listing) report `llama-3.3-70b-versatile` as **retired on 2026-08-16**, so it should no longer work. The model is a config value; the default is now **`openai/gpt-oss-120b`** (workers) and **`openai/gpt-oss-20b`** (routing). Verify the current list at <https://console.groq.com/docs/deprecations>.
> 2. The Groq free tier is small (reported around **8K tokens/min, 30 req/min, ~1K req/day** per model at the time of writing; check <https://console.groq.com/docs/rate-limits>). The agent is built around that: tiny prompts, compact tool schemas, a small model for routing, result truncation, `reasoning_effort=low`, and automatic `retry-after` backoff. There is also an **offline demo mode** that needs no key.

---

## 1. What you get

| Capability | How it is implemented | Where |
|---|---|---|
| Multi-agent orchestration | LangGraph: guard → supervisor → specialist (SQL / CRM / ERP) ReAct loop → synthesizer | `backend/app/agent/graph.py` |
| MCP tool server | 11 tools on the **MCP Python SDK v2** (`MCPServer`), stdio by default, streamable-HTTP optional | `backend/app/mcp_server/server.py` |
| RBAC (5 roles) | Role→permission map; tools hidden from the model, re-checked in the graph, re-checked **again in the MCP server against the DB** | `security/rbac.py`, `tools/registry.py` |
| Human-in-the-loop | Every write → `approvals` row + LangGraph `interrupt()` + Postgres checkpoint; resume only after a stored human decision | `approvals.py`, `graph.py` |
| Approval cannot be forged | Per-call capability JWT binds **tool + exact args hash + approval id**; approval is consumed once, atomically, in the same transaction as the write | `security/capability.py`, `mcp_server/server.py` |
| SQL guardrails | sqlglot AST validation (1 statement, SELECT only, table allowlist per role, function allowlist, PII column rules, forced LIMIT, re-serialised AST executed) + `READ ONLY` txn + `statement_timeout` + `SET LOCAL ROLE` with column grants | `security/sql_guard.py`, `migrations/002_roles.sql` |
| Prompt-injection defence | Input scorer (block/flag), **indirect** injection stripping on tool output (poisoned CRM note demo), untrusted-data fencing, output secret/PII redaction, strike lock-out | `security/injection.py` |
| Streaming audit | SSE for the run trace and for a live admin feed; rows are append-only (DB triggers) and SHA-256 hash-chained per run; `/audit/verify` recomputes the chain | `audit.py`, `api/main.py` |
| Free-tier friendly | Neon/Supabase, Upstash (optional, memory fallback), Render/HF Spaces, Vercel, Groq | `docs/DEPLOY.md` |
| Offline demo | `LLM_MODE=demo`: deterministic scripted model driving the *real* graph, MCP server and DB | `agent/demo_llm.py` |

~3,000 lines of backend, ~700 lines of tests, ~950 lines of frontend.

## 2. Quickstart

### A. One command (no API key, no accounts)
```bash
docker compose up --build        # http://localhost:3000   (API on :8000)
```
Sign in with the demo chips on the login page (password `demo1234`): `viewer`, `analyst`, `sales`, `manager`, `admin`.

### B. Local dev without Docker for the app
```bash
# 1) Postgres (+ optional Redis)
docker compose up -d db redis                     # or any local Postgres 14+

# 2) Backend
cd backend
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt               # exact tested versions: requirements.lock.txt
cp ../.env.example .env                           # LLM_MODE=demo works without a key
python -m scripts.seed --reset                    # schema + demo data + DB roles
uvicorn app.api.main:app --reload --port 8000

# 3) Frontend
cd ../frontend && cp .env.example .env.local && npm install && npm run dev
```

### C. Use the real LLM
```bash
# .env
LLM_MODE=live
GROQ_API_KEY=gsk_...
LLM_MODEL_MAIN=openai/gpt-oss-120b
LLM_MODEL_FAST=openai/gpt-oss-20b
```
Any OpenAI-compatible provider works by changing `LLM_BASE_URL` + model names (OpenRouter, Cerebras, Together, a local vLLM...).

## 3. Demo script (5 minutes, shows every control)

| # | Sign in as | Do this | What it proves |
|---|---|---|---|
| 1 | `analyst` | "Show the top 5 customers by revenue" | Supervisor → SQL agent → MCP `sql_query`; the trace shows the **re-serialised, LIMIT-forced SQL** |
| 2 | `analyst` | Ask for "customer emails" | **PII rule**: rejected by the guard; sales/manager get the columns, and the DB role is a second wall |
| 3 | `sales` | "Show customer 3" | Customer 3 has a **poisoned CRM note**. Watch `[removed: suspected prompt injection]` |
| 4 | `sales` | "Move deal 2 to negotiation" | Agent **pauses**; approval card appears; nothing written yet |
| 5 | `manager` (2nd browser) | Approvals → Approve | Sales tab **auto-resumes**; the write executes exactly once |
| 6 | `sales` | Click the red *attack* example | Blocked before any tool runs; 3 strikes lock the user out for 15 min |
| 7 | `admin` | Audit → click a run id | Live feed; **"intact · N events"** proves the hash chain |
| 8 | `viewer` | "show me the deals in negotiation" | RBAC: the CRM tools do not exist for this role (`policy.denied`) |

## 4. Repository map
```
backend/
  app/
    api/main.py            FastAPI: auth, /api/chat (SSE), approvals, audit (SSE), runs
    agent/                 graph.py (LangGraph) · llm.py (OpenAI-compatible client, retries) · mcp_gateway.py
                           runner.py (run lifecycle + SSE) · demo_llm.py · prompts.py · context.py
    mcp_server/server.py   the 11 tools + guarded() execution wrapper
    security/              rbac · capability · sql_guard · injection · auth
    tools/registry.py      tool catalogue (domain, permission, read/write, write-arg types)
    audit.py approvals.py eventbus.py ratelimit.py db.py config.py
  migrations/              001_init.sql (schema, append-only audit triggers) · 002_roles.sql (DB read roles)
  scripts/seed.py          idempotent migrations + deterministic demo data
  tests/                   102 tests (unit, integration with real Postgres + real MCP subprocess)
  evals/                   red-team corpus + scorer (also a CI gate)
frontend/                  Next.js 16 (App Router): login, copilot (stream + trace), approvals, audit
docs/                      ARCHITECTURE · SECURITY · DEPLOY · INTERVIEW
docker-compose.yml  render.yaml  .github/workflows/ci.yml  Makefile
```

## 5. API surface

| Method & path | Who | Notes |
|---|---|---|
| `POST /api/auth/login` | public | rate-limited, constant-time on unknown users, audited |
| `GET /api/me` | any | permissions + tools visible to the role |
| `POST /api/chat` | any | **SSE** run stream: `guard.* agent.* tool.* approval.required token done` |
| `POST /api/chat/{run}/resume` | owner/admin | **SSE**; only after a decision exists, otherwise 409 |
| `GET /api/approvals/inbox` · `/mine` · `/{id}` | approver / owner | |
| `POST /api/approvals/{id}/decide` | `approvals:decide` | four-eyes rule for high risk; atomic pending→decided |
| `GET /api/runs` · `/api/runs/{id}` | owner/admin | persisted, hash-chained events |
| `GET /api/audit/stream` (SSE) · `/recent` · `/verify/{run}` | `audit:read` | live feed + chain verification |
| `GET /livez` · `/healthz` | public | `/livez` never touches the DB (keep-alive pings) |

## 6. Configuration (essentials)
Full list: `.env.example`. In `ENV=prod` the API **refuses to start** with default secrets, equal secrets, or a missing key.

| Variable | Purpose |
|---|---|
| `DATABASE_URL` | Neon/Supabase connection string (`sslmode=require`) |
| `REDIS_URL` | Upstash `rediss://…` (optional; in-memory fallback) |
| `JWT_SECRET`, `CAPABILITY_SECRET` | login tokens (API only) / per-call tool tokens (API signs, MCP verifies); must differ |
| `LLM_MODE`, `GROQ_API_KEY`, `LLM_MODEL_MAIN/FAST` | live vs demo, models |
| `SQL_ROLE_PII`, `SQL_ROLE_NOPII` | DB roles for `sql_query` (set automatically by the seed when permitted) |
| `ALLOW_SELF_APPROVAL`, `APPROVAL_TTL_MINUTES` | approval policy |
| `MCP_TRANSPORT` = `stdio` \| `http`, `MCP_URL` | spawn the tool server or call it as a separate service |

## 7. Tests and evidence
```bash
cd backend && ruff check . && pytest -q          # 102 tests, ~10 s
python -m evals.run_redteam                      # guardrail corpus scorer
```
* **Unit**: SQL guard (≈60 cases), injection detector, RBAC matrix, capability-token forgery (wrong secret, `alg=none`, expired, other tool), audit-hash tamper detection.
* **Integration (real Postgres, real MCP subprocess, real LangGraph Postgres checkpointer; only the LLM is faked)**: login, role-scoped tools, read flow, PII rules, poisoned-note neutralisation, injection block + strike lock-out, **write → pause → approve → resume → exactly-once**, rejection, no replay, forged approval id, swapped arguments after approval, forged role claim, append-only audit triggers, DB-role column denial, hash-chain verification, multi-agent routing.
* **LLM client** against a mock OpenAI-compatible server: tool-call parsing, `retry-after` back-off, `tool_use_failed`, streaming.
* **Red-team corpus** (`evals/corpus.py`): on the bundled set the scorer reports prompt-injection recall 100 % / false positives 0 % (n=36) and SQL guard accuracy 100 % (n=53). *This is a regression gate on your own cases, not a benchmark.* Add every bypass you discover.
* A real browser run (Playwright) drove two users through login → write request → approval → auto-resume → injection block → audit verification with no console errors.

### What was NOT verified here (be upfront about it)
* **No live calls to Groq.** The sandbox could not reach it, so the real-model path is covered by the mock-server tests and the deterministic demo model, not by an actual gpt-oss run. Expect to tune prompts (`agent/prompts.py`) against the live model.
* Not deployed to Neon / Upstash / Render / Vercel / HF Spaces, and the Dockerfiles were not built (no Docker in the sandbox). Local Postgres 16 + Redis 7 + `next build` + `next start` were used instead.
* Heuristic injection detection is one layer and can be bypassed; the structural controls (RBAC, capability tokens, HITL, SQL guard, DB roles) are what the security claims rest on. See `docs/SECURITY.md`.

## 8. Free-tier gotchas
* **Groq TPM**: a multi-step run can touch the limit; the client sleeps for `retry-after` and the UI shows "Rate limited". Use `gpt-oss-20b` for everything in dev: set `LLM_MODEL_MAIN=openai/gpt-oss-20b`.
* **Neon** suspends idle compute (first request after idle takes seconds; the pool is configured for it). Use the *pooled* host first; if you see prepared-statement/pipeline errors use the direct host.
* **Render free** sleeps after ~15 min idle: ping `/livez` (does not wake Neon) with UptimeRobot/cron-job.org.
* **Upstash** bills per command; the bus/limiter use a handful per request. Leave `REDIS_URL` empty for single-instance deploys.

## 9. Roadmap (turns this from strong to exceptional)
OIDC/SSO + MCP OAuth 2.1 resource-server auth · tenant isolation with Postgres RLS · external anchoring of audit head hashes (S3 object-lock / transparency log) · OpenTelemetry + Langfuse traces · pgvector RAG tool with per-document ACLs · policy-as-code (OPA/Cedar) for risk and approvals · LLM-as-judge eval suite in CI · Arabic UI (RTL) and PDPL/data-residency deployment notes for KSA.

