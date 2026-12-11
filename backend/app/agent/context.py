"""Per-run context handed to graph nodes through `config["configurable"]["ctx"]`."""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from app.audit import AuditLog
from app.config import Settings
from app.ratelimit import Limiter
from app.security.rbac import Principal


class Emitter:
    """Persist an audit event (hash-chained) AND push it to the live SSE stream of this run."""

    def __init__(self, audit: AuditLog, run_id: str, principal: Principal, queue: asyncio.Queue):
        self.audit, self.run_id, self.principal, self.queue = audit, run_id, principal, queue

    async def __call__(self, type: str, payload: dict | None = None, *, persist: bool = True) -> dict:
        if persist:
            ev = await self.audit.append(self.run_id, type, payload or {}, self.principal.public())
        else:
            ev = {"run_id": self.run_id, "type": type, "payload": payload or {},
                  "ts": datetime.now(UTC).isoformat(timespec="microseconds")}
        await self.queue.put(ev)
        return ev


@dataclass
class RunCtx:
    settings: Settings
    llm: Any
    gateway: Any
    audit: AuditLog
    limiter: Limiter
    pool: Any
    principal: Principal
    emit: Emitter
