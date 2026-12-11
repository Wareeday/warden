"""Human-in-the-loop approval records. The DB row is the authority; LangGraph's interrupt is only
the control-flow mechanism that pauses the run."""
from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta

from app.security.capability import hash_args
from app.security.rbac import Principal, can_decide

_COLS = """id, run_id, requester_id, tool, args, risk, status, decided_by, decided_at, reason,
           created_at, expires_at, args_hash"""


def _public(row: dict | None) -> dict | None:
    if row is None:
        return None
    out = dict(row)
    for k in ("created_at", "expires_at", "decided_at"):
        if out.get(k):
            out[k] = out[k].isoformat()
    return out


async def create(pool, *, run_id: str, tool_call_id: str, requester_id: int, tool: str, args: dict, risk: str,
                 ttl_minutes: int) -> dict:
    """Idempotent on (run_id, tool_call_id): a re-executed graph node gets the same approval back."""
    idem = f"{run_id}:{tool_call_id}"
    expires = datetime.now(UTC) + timedelta(minutes=ttl_minutes)
    async with pool.connection() as conn:
        cur = await conn.execute(
            f"""INSERT INTO approvals (id, run_id, idem_key, requester_id, tool, args, args_hash, risk, expires_at)
                VALUES (%s,%s,%s,%s,%s,%s::jsonb,%s,%s,%s)
                ON CONFLICT (idem_key) DO UPDATE SET idem_key = EXCLUDED.idem_key
                RETURNING {_COLS}""",
            (uuid.uuid4().hex[:12], run_id, idem, requester_id, tool, json.dumps(args), hash_args(args), risk, expires),
        )
        return _public(await cur.fetchone())


async def get(pool, approval_id: str) -> dict | None:
    async with pool.connection() as conn:
        # lazily expire stale pending approvals
        await conn.execute(
            "UPDATE approvals SET status='expired' WHERE id=%s AND status='pending' AND expires_at < now()",
            (approval_id,),
        )
        cur = await conn.execute(f"SELECT {_COLS} FROM approvals WHERE id=%s", (approval_id,))
        return _public(await cur.fetchone())


async def for_run(pool, run_id: str) -> dict | None:
    async with pool.connection() as conn:
        cur = await conn.execute(
            f"SELECT {_COLS} FROM approvals WHERE run_id=%s ORDER BY created_at DESC LIMIT 1", (run_id,)
        )
        row = await cur.fetchone()
    return await get(pool, row["id"]) if row else None


async def decide(pool, approval_id: str, approver: Principal, approve: bool, reason: str | None,
                 *, allow_self: bool) -> tuple[dict | None, str | None]:
    """Returns (approval, error). Atomic: only a still-pending, non-expired approval can be decided."""
    current = await get(pool, approval_id)
    if current is None:
        return None, "not found"
    ok, why = can_decide(approver, current["requester_id"], current["risk"], allow_self=allow_self)
    if not ok:
        return current, why
    async with pool.connection() as conn:
        cur = await conn.execute(
            f"""UPDATE approvals SET status=%s, decided_by=%s, decided_at=now(), reason=%s
                WHERE id=%s AND status='pending' AND expires_at > now()
                RETURNING {_COLS}""",
            ("approved" if approve else "rejected", approver.id, (reason or "")[:300], approval_id),
        )
        row = await cur.fetchone()
    if row is None:
        return await get(pool, approval_id), "approval is no longer pending"
    return _public(row), None


async def list_inbox(pool, approver: Principal, *, allow_self: bool) -> list[dict]:
    async with pool.connection() as conn:
        await conn.execute("UPDATE approvals SET status='expired' WHERE status='pending' AND expires_at < now()")
        cur = await conn.execute(
            """SELECT a.id, a.run_id, a.tool, a.args, a.risk, a.status, a.created_at, a.expires_at,
                      a.requester_id, u.email AS requester, r.question
               FROM approvals a JOIN users u ON u.id=a.requester_id JOIN runs r ON r.run_id=a.run_id
               WHERE a.status='pending' ORDER BY a.created_at DESC LIMIT 50""")
        rows = await cur.fetchall()
    out = []
    for r in rows:
        ok, _ = can_decide(approver, r["requester_id"], r["risk"], allow_self=allow_self)
        r["can_decide"] = ok
        out.append(_public(r))
    return out


async def list_mine(pool, user_id: int) -> list[dict]:
    async with pool.connection() as conn:
        await conn.execute("UPDATE approvals SET status='expired' WHERE status='pending' AND expires_at < now()")
        cur = await conn.execute(
            f"""SELECT {_COLS} FROM approvals WHERE requester_id=%s ORDER BY created_at DESC LIMIT 30""", (user_id,))
        return [_public(r) for r in await cur.fetchall()]
