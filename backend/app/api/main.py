"""HTTP API (FastAPI). Run: uvicorn app.api.main:app --port 8000"""
from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager

import jwt
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from app import approvals
from app.agent.demo_llm import DemoLLM
from app.agent.graph import build_graph
from app.agent.llm import LLM
from app.agent.mcp_gateway import MCPGateway
from app.agent.runner import HEARTBEAT_SECONDS, RunManager, sse
from app.audit import AUDIT_CHANNEL, AuditLog
from app.config import get_settings
from app.db import open_pool
from app.eventbus import make_bus
from app.ratelimit import Limiter
from app.security.auth import decode_login_token, issue_login_token, verify_password
from app.security.rbac import Principal
from app.tools.registry import tools_allowed

log = logging.getLogger("copilot.api")
logging.basicConfig(level=logging.INFO)
settings = get_settings()

SSE_HEADERS = {"Cache-Control": "no-cache, no-transform", "X-Accel-Buffering": "no", "Connection": "keep-alive"}


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings.assert_safe_for_prod()
    pool = await open_pool(settings.database_url, max_size=8)
    bus = make_bus(settings.redis_url)
    limiter = Limiter(settings.redis_url)
    audit = AuditLog(pool, bus)
    if settings.checkpoint_backend == "postgres":
        from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver

        checkpointer = AsyncPostgresSaver(pool)
        await checkpointer.setup()
    else:
        from langgraph.checkpoint.memory import InMemorySaver

        checkpointer = InMemorySaver()
    gateway = MCPGateway(settings)
    await gateway.start()
    llm = DemoLLM() if settings.llm_mode == "demo" else LLM(settings)
    app.state.pool, app.state.bus, app.state.limiter, app.state.audit = pool, bus, limiter, audit
    app.state.gateway = gateway
    app.state.runs = RunManager(settings=settings, graph=build_graph(checkpointer), llm=llm, gateway=gateway,
                                audit=audit, limiter=limiter, pool=pool)
    log.info("ready: tools=%s checkpoint=%s redis=%s", gateway.tool_names(), settings.checkpoint_backend, bool(settings.redis_url))
    try:
        yield
    finally:
        await gateway.stop()
        await limiter.close()
        await bus.close()
        await pool.close()


app = FastAPI(title="Enterprise MCP Copilot", version="1.0.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware, allow_origins=[o.strip() for o in settings.cors_origins.split(",") if o.strip()],
    allow_methods=["GET", "POST"], allow_headers=["Authorization", "Content-Type"], allow_credentials=False,
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    if request.url.path.startswith("/api") and "Cache-Control" not in resp.headers:
        resp.headers["Cache-Control"] = "no-store"
    return resp


# ------------------------------------------------------------------ dependencies
async def current_user(request: Request, authorization: str | None = Header(default=None)) -> Principal:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(401, "missing bearer token")
    try:
        uid = decode_login_token(settings.jwt_secret, authorization.split(" ", 1)[1])
    except (jwt.PyJWTError, ValueError):
        raise HTTPException(401, "invalid or expired token") from None
    async with request.app.state.pool.connection() as conn:
        cur = await conn.execute("SELECT id, email, name, role, is_active FROM users WHERE id=%s", (uid,))
        row = await cur.fetchone()
    if not row or not row["is_active"]:
        raise HTTPException(401, "account disabled")
    return Principal.from_user(row)


def require(perm: str):
    async def dep(user: Principal = Depends(current_user)) -> Principal:
        if not user.can(perm):
            raise HTTPException(403, f"requires {perm}")
        return user

    return dep


def client_ip(request: Request) -> str:
    fwd = request.headers.get("x-forwarded-for")
    return fwd.split(",")[0].strip() if fwd else (request.client.host if request.client else "unknown")


# ------------------------------------------------------------------ models
class LoginIn(BaseModel):
    email: str = Field(max_length=200)
    password: str = Field(max_length=200)


class ChatIn(BaseModel):
    question: str = Field(min_length=1, max_length=settings.max_question_chars)


class DecideIn(BaseModel):
    approve: bool
    reason: str | None = Field(default=None, max_length=300)


# ------------------------------------------------------------------ auth
@app.get("/livez")
async def livez():
    """Cheap liveness probe for uptime pingers: does NOT touch the database (lets Neon autosuspend)."""
    return {"ok": True}


@app.get("/healthz")
async def healthz(request: Request):
    async with request.app.state.pool.connection() as conn:
        await conn.execute("SELECT 1")
    return {"ok": True, "mcp_tools": len(request.app.state.gateway.tool_names())}


@app.post("/api/auth/login")
async def login(body: LoginIn, request: Request):
    st = request.app.state
    allowed, _ = await st.limiter.hit(f"rl:login:{client_ip(request)}", settings.login_rate_per_min)
    if not allowed:
        raise HTTPException(429, "too many login attempts; wait a minute")
    email = body.email.strip().lower()
    async with st.pool.connection() as conn:
        cur = await conn.execute("SELECT id, email, name, role, is_active, password_hash FROM users WHERE email=%s", (email,))
        row = await cur.fetchone()
    ok = await asyncio.to_thread(verify_password, body.password, row["password_hash"] if row else None)
    ok = bool(ok and row and row["is_active"])
    await st.audit.append("system", "auth.login" if ok else "auth.login_failed",
                          {"email": email, "ip": client_ip(request)}, row and {"id": row["id"], "email": email, "role": row["role"]})
    if not ok:
        raise HTTPException(401, "invalid email or password")
    p = Principal.from_user(row)
    return {"access_token": issue_login_token(settings.jwt_secret, p.id, p.role, settings.login_ttl_minutes),
            "user": p.public(), "permissions": sorted(p.perms)}


@app.get("/api/me")
async def me(user: Principal = Depends(current_user)):
    return {"user": user.public(), "permissions": sorted(user.perms),
            "tools": {d: tools_allowed(user.role, d) for d in ("sql", "crm", "erp")}}


# ------------------------------------------------------------------ chat (SSE)
@app.post("/api/chat")
async def chat(body: ChatIn, request: Request, user: Principal = Depends(current_user)):
    st = request.app.state
    allowed, _ = await st.limiter.hit(f"rl:chat:{user.id}", settings.chat_rate_per_min)
    if not allowed:
        raise HTTPException(429, "rate limit: too many requests per minute")
    if await st.limiter.get(f"strikes:{user.id}") >= settings.injection_strike_limit:
        raise HTTPException(429, "temporarily locked after repeated policy violations; try again in 15 minutes")
    return StreamingResponse(st.runs.stream_new(user, body.question.strip()), media_type="text/event-stream", headers=SSE_HEADERS)


async def _load_run(request: Request, run_id: str, user: Principal) -> dict:
    async with request.app.state.pool.connection() as conn:
        cur = await conn.execute("SELECT * FROM runs WHERE run_id=%s", (run_id,))
        run = await cur.fetchone()
    if not run or (run["user_id"] != user.id and not user.can("audit:read")):
        raise HTTPException(404, "run not found")
    return run


@app.post("/api/chat/{run_id}/resume")
async def resume(run_id: str, request: Request, user: Principal = Depends(current_user)):
    st = request.app.state
    run = await _load_run(request, run_id, user)
    if run["status"] != "awaiting_approval":
        raise HTTPException(409, f"run is {run['status']}, nothing to resume")
    ap = await approvals.for_run(st.pool, run_id)
    if not ap or ap["status"] == "pending":
        raise HTTPException(409, "approval is still pending")
    async with st.pool.connection() as conn:
        cur = await conn.execute("SELECT id, email, name, role FROM users WHERE id=%s", (run["user_id"],))
        requester = Principal.from_user(await cur.fetchone())
    return StreamingResponse(st.runs.stream_resume(requester, run_id, resumed_by=user.email),
                             media_type="text/event-stream", headers=SSE_HEADERS)


# ------------------------------------------------------------------ approvals
@app.get("/api/approvals/inbox")
async def approvals_inbox(request: Request, user: Principal = Depends(require("approvals:decide"))):
    return {"items": await approvals.list_inbox(request.app.state.pool, user, allow_self=settings.allow_self_approval)}


@app.get("/api/approvals/mine")
async def approvals_mine(request: Request, user: Principal = Depends(current_user)):
    return {"items": await approvals.list_mine(request.app.state.pool, user.id)}


@app.get("/api/approvals/{approval_id}")
async def approval_detail(approval_id: str, request: Request, user: Principal = Depends(current_user)):
    ap = await approvals.get(request.app.state.pool, approval_id)
    if not ap or (ap["requester_id"] != user.id and not user.can("approvals:decide")):
        raise HTTPException(404, "approval not found")
    return ap


@app.post("/api/approvals/{approval_id}/decide")
async def approval_decide(approval_id: str, body: DecideIn, request: Request,
                          user: Principal = Depends(require("approvals:decide"))):
    st = request.app.state
    ap, err = await approvals.decide(st.pool, approval_id, user, body.approve, body.reason, allow_self=settings.allow_self_approval)
    if ap is None:
        raise HTTPException(404, "approval not found")
    if err:
        await st.audit.append(ap["run_id"], "approval.decision_denied", {"approval_id": approval_id, "reason": err}, user.public())
        raise HTTPException(403 if "role" in err or "self" in err or "four-eyes" in err else 409, err)
    await st.audit.append(ap["run_id"], "approval.decided", {
        "approval_id": approval_id, "status": ap["status"], "risk": ap["risk"], "tool": ap["tool"],
        "reason": ap.get("reason")}, user.public())
    return ap


# ------------------------------------------------------------------ runs & audit
@app.get("/api/runs")
async def list_runs(request: Request, user: Principal = Depends(current_user)):
    sql = "SELECT r.run_id, r.question, r.status, r.created_at, u.email FROM runs r JOIN users u ON u.id=r.user_id "
    args: tuple = ()
    if not user.can("audit:read"):
        sql, args = sql + "WHERE r.user_id=%s ", (user.id,)
    async with request.app.state.pool.connection() as conn:
        cur = await conn.execute(sql + "ORDER BY r.created_at DESC LIMIT 30", args)
        rows = await cur.fetchall()
    for r in rows:
        r["created_at"] = r["created_at"].isoformat()
    return {"items": rows}


@app.get("/api/runs/{run_id}")
async def run_detail(run_id: str, request: Request, user: Principal = Depends(current_user)):
    run = await _load_run(request, run_id, user)
    st = request.app.state
    run["created_at"] = run["created_at"].isoformat()
    run["finished_at"] = run["finished_at"].isoformat() if run["finished_at"] else None
    return {"run": run, "events": await st.audit.for_run(run_id), "approval": await approvals.for_run(st.pool, run_id)}


@app.get("/api/audit/recent")
async def audit_recent(request: Request, user: Principal = Depends(require("audit:read"))):
    return {"events": await request.app.state.audit.recent(60)}


@app.get("/api/audit/verify/{run_id}")
async def audit_verify(run_id: str, request: Request, user: Principal = Depends(require("audit:read"))):
    return await request.app.state.audit.verify_chain(run_id)


@app.get("/api/audit/stream")
async def audit_stream(request: Request, user: Principal = Depends(require("audit:read"))):
    bus = request.app.state.bus

    async def gen():
        async with bus.subscribe(AUDIT_CHANNEL) as q:
            yield ": connected\n\n"
            while True:
                if await request.is_disconnected():
                    return
                try:
                    ev = await asyncio.wait_for(q.get(), HEARTBEAT_SECONDS)
                except TimeoutError:
                    yield ": ping\n\n"
                    continue
                yield sse({**ev, "type": "audit"} | {"event": ev.get("type")})

    return StreamingResponse(gen(), media_type="text/event-stream", headers=SSE_HEADERS)
