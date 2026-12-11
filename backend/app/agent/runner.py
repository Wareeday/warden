"""Run lifecycle + SSE streaming. The graph runs in its own task: if the browser disconnects the run
still finishes (or pauses at the approval gate) and its audit trail stays complete."""
from __future__ import annotations

import asyncio
import json
import logging
import uuid

from langgraph.types import Command

from app import approvals
from app.agent.context import Emitter, RunCtx
from app.agent.llm import LLMError
from app.security.rbac import Principal

log = logging.getLogger("copilot.runner")
_END = object()
HEARTBEAT_SECONDS = 15


def sse(event: dict) -> str:
    return f"event: {event.get('type', 'message')}\ndata: {json.dumps(event, default=str, ensure_ascii=False)}\n\n"


class RunManager:
    def __init__(self, *, settings, graph, llm, gateway, audit, limiter, pool):
        self.settings, self.graph, self.llm, self.gateway = settings, graph, llm, gateway
        self.audit, self.limiter, self.pool = audit, limiter, pool
        self._tasks: set[asyncio.Task] = set()

    async def _history(self, user_id: int) -> list[dict]:
        async with self.pool.connection() as conn:
            cur = await conn.execute(
                "SELECT question, answer FROM runs WHERE user_id=%s AND status='done' AND answer IS NOT NULL "
                "ORDER BY created_at DESC LIMIT 3", (user_id,))
            rows = await cur.fetchall()
        return [{"q": r["question"][:200], "a": (r["answer"] or "")[:300]} for r in reversed(rows)]

    def _ctx(self, principal: Principal, run_id: str, queue: asyncio.Queue) -> RunCtx:
        return RunCtx(settings=self.settings, llm=self.llm, gateway=self.gateway, audit=self.audit,
                      limiter=self.limiter, pool=self.pool, principal=principal,
                      emit=Emitter(self.audit, run_id, principal, queue))

    def _spawn(self, coro) -> asyncio.Task:
        task = asyncio.create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return task

    async def stream_new(self, principal: Principal, question: str):
        run_id = uuid.uuid4().hex[:16]
        async with self.pool.connection() as conn:
            await conn.execute("INSERT INTO runs (run_id, user_id, question) VALUES (%s,%s,%s)",
                               (run_id, principal.id, question))
        q: asyncio.Queue = asyncio.Queue()
        ctx = self._ctx(principal, run_id, q)
        inp = {"question": question, "user": principal.public(), "run_id": run_id,
               "history": await self._history(principal.id), "findings": [], "hops": 0, "steps": 0,
               "scratch": [], "domain": None, "pending_write": None, "approval": None, "blocked": None}
        cfg = {"configurable": {"thread_id": run_id, "ctx": ctx}, "recursion_limit": 80}
        self._spawn(self._drive(inp, cfg, ctx, q, run_id, started={"question": question[:300]}))
        async for chunk in self._pump(q):
            yield chunk

    async def stream_resume(self, requester: Principal, run_id: str, resumed_by: str):
        ap = await approvals.for_run(self.pool, run_id)
        q: asyncio.Queue = asyncio.Queue()
        ctx = self._ctx(requester, run_id, q)
        cfg = {"configurable": {"thread_id": run_id, "ctx": ctx}, "recursion_limit": 80}
        async with self.pool.connection() as conn:
            await conn.execute("UPDATE runs SET status='running' WHERE run_id=%s", (run_id,))
        cmd = Command(resume={"approval_id": ap["id"], "status": ap["status"]})
        self._spawn(self._drive(cmd, cfg, ctx, q, run_id, started={"resumed_by": resumed_by, "approval": ap["status"]},
                                kind="run.resumed"))
        async for chunk in self._pump(q):
            yield chunk

    async def _drive(self, inp, cfg, ctx: RunCtx, q: asyncio.Queue, run_id: str, *, started: dict, kind: str = "run.started"):
        emit = ctx.emit
        try:
            await emit(kind, started)
            await self.graph.ainvoke(inp, cfg)
            snap = await self.graph.aget_state(cfg)
            if snap.next:  # paused at the HITL gate
                ap = await approvals.for_run(self.pool, run_id)
                await emit("run.paused", {"approval_id": ap["id"], "risk": ap["risk"], "tool": ap["tool"]})
                await q.put({"type": "done", "payload": {"status": "awaiting_approval", "run_id": run_id, "approval": ap}})
                return
            vals = snap.values
            status = "blocked" if vals.get("blocked") else "done"
            answer = vals.get("answer") or ""
            async with self.pool.connection() as conn:
                await conn.execute("UPDATE runs SET status=%s, answer=%s, finished_at=now() WHERE run_id=%s",
                                   (status, answer, run_id))
            await emit("run.finished", {"status": status})
            await q.put({"type": "done", "payload": {"status": status, "run_id": run_id, "answer": answer}})
        except Exception as e:  # noqa: BLE001
            log.exception("run %s failed", run_id)
            msg = str(e) if isinstance(e, LLMError) else "internal error"
            try:
                async with self.pool.connection() as conn:
                    await conn.execute("UPDATE runs SET status='error', finished_at=now() WHERE run_id=%s", (run_id,))
                await emit("run.error", {"error": msg[:300], "type": type(e).__name__})
            except Exception:  # noqa: BLE001
                log.exception("could not record failure")
            await q.put({"type": "done", "payload": {"status": "error", "run_id": run_id, "error": msg}})
        finally:
            await q.put(_END)

    async def _pump(self, q: asyncio.Queue):
        while True:
            try:
                item = await asyncio.wait_for(q.get(), HEARTBEAT_SECONDS)
            except TimeoutError:
                yield ": ping\n\n"  # keeps Render/HF/nginx from closing an idle stream
                continue
            if item is _END:
                return
            yield sse(item)
