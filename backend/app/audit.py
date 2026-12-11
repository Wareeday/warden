"""Tamper-evident audit trail: append-only table, SHA-256 hash chain per run, live fan-out."""
from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime

from app.eventbus import EventBus
from app.security.injection import redact_secrets

GENESIS = "0" * 64
AUDIT_CHANNEL = "audit:all"
_SENSITIVE_KEYS = {"auth_token", "password", "authorization", "token", "password_hash", "secret"}


def _canon(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def scrub(value, depth: int = 0):
    """Make a payload safe to persist: drop secrets, cap sizes, normalise to pure JSON types."""
    if depth > 6:
        return "[truncated]"
    if isinstance(value, dict):
        return {
            str(k): ("[redacted]" if str(k).lower() in _SENSITIVE_KEYS else scrub(v, depth + 1))
            for k, v in list(value.items())[:60]
        }
    if isinstance(value, (list, tuple)):
        return [scrub(v, depth + 1) for v in list(value)[:40]]
    if isinstance(value, str):
        return redact_secrets(value)[:1500]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return str(value)[:300]


def compute_hash(prev_hash: str, run_id: str, seq: int, ts_iso: str, actor_id, role, event_type: str, payload) -> str:
    body = _canon(
        {"run_id": run_id, "seq": seq, "ts": ts_iso, "actor_id": actor_id, "role": role,
         "type": event_type, "payload": payload}
    )
    return hashlib.sha256(f"{prev_hash}|{body}".encode()).hexdigest()


def _iso(ts: datetime) -> str:
    return ts.astimezone(UTC).isoformat(timespec="microseconds")


class AuditLog:
    def __init__(self, pool, bus: EventBus | None = None):
        self.pool = pool
        self.bus = bus

    async def append(self, run_id: str, event_type: str, payload: dict | None = None, actor: dict | None = None) -> dict:
        payload = scrub(payload or {})
        actor = actor or {}
        ts = datetime.now(UTC)
        async with self.pool.connection() as conn:
            async with conn.transaction():
                # serialises writers (API + MCP processes) that share a run chain
                await conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (run_id,))
                cur = await conn.execute(
                    "SELECT seq, hash FROM audit_log WHERE run_id=%s ORDER BY seq DESC LIMIT 1", (run_id,)
                )
                last = await cur.fetchone()
                seq = (last["seq"] + 1) if last else 1
                prev = last["hash"] if last else GENESIS
                h = compute_hash(prev, run_id, seq, _iso(ts), actor.get("id"), actor.get("role"), event_type, payload)
                await conn.execute(
                    """INSERT INTO audit_log (run_id, seq, ts, actor_id, actor_email, role, event_type, payload, prev_hash, hash)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s::jsonb,%s,%s)""",
                    (run_id, seq, ts, actor.get("id"), actor.get("email"), actor.get("role"), event_type,
                     json.dumps(payload), prev, h),
                )
        event = {
            "run_id": run_id, "seq": seq, "ts": _iso(ts), "type": event_type, "payload": payload,
            "actor": actor.get("email"), "role": actor.get("role"), "hash": h[:12], "prev": prev[:12],
        }
        if self.bus:
            await self.bus.publish(AUDIT_CHANNEL, event)
        return event

    async def verify_chain(self, run_id: str) -> dict:
        async with self.pool.connection() as conn:
            cur = await conn.execute("SELECT * FROM audit_log WHERE run_id=%s ORDER BY seq", (run_id,))
            rows = await cur.fetchall()
        prev = GENESIS
        for i, r in enumerate(rows, start=1):
            expect = compute_hash(
                prev, r["run_id"], r["seq"], _iso(r["ts"]), r["actor_id"], r["role"], r["event_type"], r["payload"]
            )
            if r["seq"] != i or r["prev_hash"] != prev or r["hash"] != expect:
                return {"run_id": run_id, "ok": False, "events": len(rows), "broken_at_seq": r["seq"]}
            prev = r["hash"]
        return {"run_id": run_id, "ok": True, "events": len(rows), "head": prev[:12]}

    async def for_run(self, run_id: str) -> list[dict]:
        async with self.pool.connection() as conn:
            cur = await conn.execute(
                """SELECT run_id, seq, ts, actor_email AS actor, role, event_type AS type, payload,
                          left(hash,12) AS hash, left(prev_hash,12) AS prev
                   FROM audit_log WHERE run_id=%s ORDER BY seq""", (run_id,))
            rows = await cur.fetchall()
        for r in rows:
            r["ts"] = _iso(r["ts"])
        return rows

    async def recent(self, limit: int = 60) -> list[dict]:
        async with self.pool.connection() as conn:
            cur = await conn.execute(
                """SELECT run_id, seq, ts, actor_email AS actor, role, event_type AS type, payload,
                          left(hash,12) AS hash, left(prev_hash,12) AS prev
                   FROM audit_log ORDER BY id DESC LIMIT %s""", (min(limit, 200),))
            rows = await cur.fetchall()
        for r in rows:
            r["ts"] = _iso(r["ts"])
        return list(reversed(rows))
