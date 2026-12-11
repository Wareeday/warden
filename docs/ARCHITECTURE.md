# Architecture

## 1. Request lifecycle (write path, the interesting one)

```mermaid
sequenceDiagram
    participant U as Sales rep (browser)
    participant API as FastAPI
    participant G as LangGraph
    participant L as LLM (Groq)
    participant M as MCP server
    participant DB as Postgres
    participant H as Manager (browser)

    U->>API: POST /api/chat "Move deal 2 to negotiation" (SSE)
    API->>G: run(thread_id = run_id)
    G->>G: guard_input (injection score, strikes)
    G->>L: supervisor (small model) -> crm_agent
    G->>L: worker with ONLY the tools sales_rep may use
    L-->>G: tool_call crm_update_deal_stage(deal_id=2, new_stage=negotiation)
    G->>G: tools node: RBAC re-check, normalise args, WRITE => never executed here
    G->>DB: INSERT approvals (status=pending, args_hash)   [idempotent]
    G-->>U: SSE approval.required, run.paused, done(status=awaiting_approval)
    Note over G,DB: graph state persisted in the Postgres checkpointer (interrupt)
    H->>API: POST /api/approvals/{id}/decide {approve:true}
    API->>DB: UPDATE ... WHERE status='pending' AND expires_at>now()   [four-eyes check first]
    U->>API: (auto, polling) POST /api/chat/{run}/resume
    API->>G: Command(resume=...)
    G->>DB: read approval row (authority) -> approved
    G->>M: tools/call crm_update_deal_stage + capability JWT {tool, args_hash, approval_id}
    M->>M: verify JWT, user active & role unchanged (DB), permission, args hash
    M->>DB: BEGIN; UPDATE approvals SET status='executed' WHERE approved AND unused AND args match RETURNING id; UPDATE deals ...; COMMIT
    M->>DB: audit row (hash-chained)
    G-->>U: SSE tokens + done
```

## 2. The graph

```
START -> guard_input --blocked--> finalize_blocked -> END
              |
          supervisor <-----------------------------------+
              |  (FINISH)                                |
              v                                          |
         synthesize -> END       worker -- no tool call --+  (records a finding)
                                   |  ^
                          tool calls  |
                                   v  |
                                  tools --- write proposed ---> request_approval -> await_approval(interrupt) -> execute_write -> worker
```

* **State** is plain JSON (messages are OpenAI-format dicts), so checkpoints are portable and cheap.
* **supervisor** uses the *fast* model (or no LLM at all when the role has a single specialist) and falls back to keyword routing if the model returns garbage.
* **worker** is one ReAct loop per specialist with a step budget (`MAX_TOOL_STEPS`); when the budget is spent it is forced to answer without tools.
* **tools** executes read tools in parallel. A write tool is *only ever proposed*: one per turn, extra ones are answered with "deferred".
* `request_approval` and `await_approval` are separate nodes on purpose: LangGraph re-runs a node from its first line when resuming, so the side effect (creating the approval row) must not share a node with `interrupt()`. It is also idempotent on `(run_id, tool_call_id)`.
* **execute_write** trusts the DB row, not the resume payload, and handles `rejected`, `expired`, and "already executed" (crash-after-write) explicitly.
* **synthesize** skips the LLM when there is a single finding (saves ~1 call / 1-2K tokens of a tight TPM budget).

## 3. MCP design decisions

* **SDK v2.** The Python SDK moved `FastMCP` to `mcp.server.mcpserver.MCPServer` and added a unified `mcp.client.client.Client` (stdio / URL / in-process). `requirements.txt` pins `mcp>=2.3,<3`. If you must stay on v1, only `mcp_server/server.py` (import line) and `agent/mcp_gateway.py` (client) change.
* **Transport.** Default is **stdio**: the API spawns the tool server as a subprocess with a *minimal environment* (DB URL + capability secret; never the LLM key or login secret). For a split deployment set `MCP_TRANSPORT=http` and run `MCP_SERVER_TRANSPORT=streamable-http python -m app.mcp_server` as its own service behind a private network.
* **Identity travels in an argument, not in the model's hands.** Each tool has a hidden `auth_token`. The gateway strips it from the schemas given to the LLM and overwrites anything the model might send. Tokens are minted per call (60 s) and bound to a single tool; write tokens additionally bind `args_hash` and `approval_id`.
* **Connection ownership.** The MCP client lives in one background task (`MCPGateway._runner`) so anyio cancel scopes are entered and exited by the same task; calls restart the connection once on failure.
* **Errors as data.** Denials and business failures come back as `{"ok": false, "error": ...}` so the model can explain or correct itself; unexpected exceptions are logged and surfaced as "internal error" (the SDK masks them anyway).

## 4. Data model

`users` · `customers` (PII: email, phone) · `deals` · `crm_notes` (untrusted free text) · `products` · `orders` · `order_items` · `purchase_orders`
Control plane: `runs` (status machine: running / awaiting_approval / done / blocked / error) · `approvals` (idempotency key, args JSONB, args_hash, risk, status, decided_by, consumed_at, expires_at) · `audit_log` (run_id, seq, ts, actor, event_type, payload, prev_hash, hash; UPDATE/DELETE/TRUNCATE blocked by triggers) · LangGraph checkpoint tables (created by `AsyncPostgresSaver.setup()`).

## 5. Streaming

* The graph runs in its **own asyncio task** and pushes events into a per-run queue; the HTTP response drains it. If the browser disconnects the run still completes or pauses, so the audit trail is never half-written.
* Events are `event: <type>\ndata: <json>` frames, with `: ping` heartbeats every 15 s (Render/HF proxies close idle streams). `fetch()` + `ReadableStream` is used instead of `EventSource` because chat needs POST + `Authorization`.
* Tokens (`token` events) are not persisted; everything else is written to `audit_log` first, then streamed (so what the user saw is always in the log).
* The admin feed (`/api/audit/stream`) subscribes to an event bus: in-memory by default, Redis pub/sub when `REDIS_URL` is set (multi-instance safe).

## 6. Token budget (why it fits on a free tier)
Routing on the 20B model; tools filtered per role and per specialist (3-5 schemas, titles stripped); tool results truncated to 3.5K chars and row-limited; `reasoning_effort=low`; one write per turn; no LLM for single-specialist roles or single-finding synthesis; global concurrency semaphore; `retry-after`-aware backoff surfaced in the UI.
