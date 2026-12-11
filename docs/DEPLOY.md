# Deploying on the free tier

Order matters: database -> (cache) -> LLM key -> backend -> frontend -> back to the backend to set CORS.

## 1. Postgres: Neon (or Supabase)
1. Create a project; copy the **pooled** connection string. It must end with `?sslmode=require`.
2. That string is `DATABASE_URL`. First boot with `SEED_ON_START=true` creates the schema, the `copilot_ro_*` roles (project owner role can create roles), and the demo users.
3. If the first requests after idle are slow, that is Neon waking its compute. The pool already uses `check=` and `max_idle=240`.
4. If you see `prepared statement` / pipeline errors on the pooled host, switch `DATABASE_URL` to the **direct** host (the pool is small: 8 API + 5 MCP connections).
5. Supabase: use the *transaction pooler* URL (port 6543) first, session pooler (5432) as fallback. Role creation may need the SQL editor if the connecting role lacks `CREATEROLE`; without the roles the AST guard still applies (the app logs a warning).

## 2. Redis: Upstash (optional)
Create a database, copy the TLS URL (`rediss://default:<password>@<host>:6379`) into `REDIS_URL`. It powers rate limits, strike counters and the live audit fan-out across instances. A single instance works fine without it.

## 3. LLM: Groq
Create a key at console.groq.com and set `GROQ_API_KEY`. Defaults: `openai/gpt-oss-120b` (workers) and `openai/gpt-oss-20b` (routing). Check `https://console.groq.com/docs/rate-limits` for the limits of your plan. To stretch a free tier, set both models to `openai/gpt-oss-20b`.

## 4a. Backend on Render
1. Push this repo to GitHub. In Render: **New > Blueprint**, pick the repo (it reads `render.yaml`).
2. Fill the `sync: false` variables: `DATABASE_URL`, `REDIS_URL` (or leave empty), `GROQ_API_KEY`, `CORS_ORIGINS` (your Vercel URL, set it after step 5), `SEED_PASSWORD`.
3. Deploy. Health check: `GET /healthz`. Keep it warm with an uptime pinger on **`/livez`** (does not wake the database).

## 4b. Backend on Hugging Face Spaces (alternative)
```bash
git clone https://huggingface.co/spaces/<you>/warden-api && cd warden-api
cp -r /path/to/mcp-enterprise-copilot/backend/. .
printf -- '---\ntitle: Warden API\nsdk: docker\napp_port: 7860\n---\n' > README.md
git add . && git commit -m "deploy" && git push
```
In the Space settings add **variable** `PORT=7860` and the same secrets/variables as Render (`ENV=prod`, `DATABASE_URL`, `GROQ_API_KEY`, `JWT_SECRET`, `CAPABILITY_SECRET`, `CORS_ORIGINS`, `SQL_ROLE_PII`, `SQL_ROLE_NOPII`, `SEED_ON_START=true`, `SEED_PASSWORD`). The Dockerfile already runs as uid 1000, as Spaces require. Free Spaces pause when idle; the first request wakes them.

## 5. Frontend on Vercel
1. Import the repo, set **Root Directory = `frontend`**.
2. Environment variables: `NEXT_PUBLIC_API_URL=https://<your-api-host>` and `NEXT_PUBLIC_DEMO_ACCOUNTS=true` (portfolio demo) or `false` (anything real). These are inlined at build time: redeploy after changing them.
3. Copy the production URL into the backend's `CORS_ORIGINS` (exact origin, no trailing slash; comma-separate to add preview URLs) and redeploy the backend.

## 6. Smoke test
```bash
API=https://<api-host>
curl -s $API/healthz                                   # {"ok":true,"mcp_tools":11}
TOKEN=$(curl -s -X POST $API/api/auth/login -H 'content-type: application/json' \
  -d '{"email":"analyst@acme.test","password":"<SEED_PASSWORD>"}' | python3 -c 'import sys,json;print(json.load(sys.stdin)["access_token"])')
curl -sN -X POST $API/api/chat -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"question":"Show the top 5 customers by revenue"}' | grep '^event:'
```
You should see `guard.input`, `agent.route`, `tool.call`, `tool.result`, `token`, `answer.final`, `done` arriving incrementally.

## 7. Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| API exits: "Unsafe production config" | Default/short secrets, equal secrets, or missing `GROQ_API_KEY` while `LLM_MODE=live`. Generate with `python -c "import secrets;print(secrets.token_urlsafe(48))"` |
| Browser: CORS error | `CORS_ORIGINS` must equal the page origin exactly (scheme + host, no slash) |
| Stream stalls / arrives all at once | A proxy is buffering. We send `X-Accel-Buffering: no` and 15 s heartbeats; on Cloudflare/nginx disable response buffering for `/api/chat` |
| "LLM unavailable after retries" | Groq rate limit. Wait a minute, use the 20B model for both roles, lower `MAX_TOOL_STEPS`, or switch `LLM_BASE_URL` to another OpenAI-compatible provider |
| Run stuck at "waiting for approval" | Approver must hold `approvals:decide` and (default) be a different user. Approvals expire after `APPROVAL_TTL_MINUTES` |
| `permission denied for table` from `sql_query` | Expected: the DB role refuses what the guard would also refuse. For tables you add, extend `SQL_TABLES`, `SCHEMA` **and** `002_roles.sql` |
| `could not start MCP server` | The subprocess failed to import or reach the DB; run `python -m app.mcp_server` by hand with the same env to see the error |
| Pending approvals lost after a restart | `CHECKPOINT_BACKEND=memory` was used. Use `postgres` (default) |
