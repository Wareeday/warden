"""Tiny pub/sub used for the live audit feed. Memory for dev, Redis (Upstash) for multi-instance."""
from __future__ import annotations

import asyncio
import json
import logging
from collections import defaultdict
from contextlib import asynccontextmanager

log = logging.getLogger("copilot.bus")


class EventBus:
    async def publish(self, channel: str, event: dict) -> None:  # pragma: no cover - interface
        raise NotImplementedError

    def subscribe(self, channel: str):  # async context manager yielding an asyncio.Queue
        raise NotImplementedError

    async def close(self) -> None:
        return None


class MemoryBus(EventBus):
    def __init__(self) -> None:
        self._subs: dict[str, set[asyncio.Queue]] = defaultdict(set)

    async def publish(self, channel: str, event: dict) -> None:
        for q in list(self._subs[channel]):
            if q.full():  # slow consumer: drop oldest instead of blocking the agent
                q.get_nowait()
            q.put_nowait(event)

    @asynccontextmanager
    async def subscribe(self, channel: str):
        q: asyncio.Queue = asyncio.Queue(maxsize=500)
        self._subs[channel].add(q)
        try:
            yield q
        finally:
            self._subs[channel].discard(q)


class RedisBus(EventBus):
    def __init__(self, url: str) -> None:
        import redis.asyncio as aioredis

        self.r = aioredis.from_url(url, decode_responses=True)

    async def publish(self, channel: str, event: dict) -> None:
        try:
            await self.r.publish(channel, json.dumps(event, default=str))
        except Exception:  # audit rows are already in Postgres; never fail a run because the feed is down
            log.warning("redis publish failed", exc_info=True)

    @asynccontextmanager
    async def subscribe(self, channel: str):
        q: asyncio.Queue = asyncio.Queue(maxsize=500)
        pubsub = self.r.pubsub()
        await pubsub.subscribe(channel)

        async def pump():
            try:
                async for msg in pubsub.listen():
                    if msg.get("type") == "message":
                        if q.full():
                            q.get_nowait()
                        q.put_nowait(json.loads(msg["data"]))
            except asyncio.CancelledError:
                raise
            except Exception:
                log.warning("redis subscribe pump stopped", exc_info=True)

        task = asyncio.create_task(pump())
        try:
            yield q
        finally:
            task.cancel()
            try:
                await pubsub.unsubscribe(channel)
                await pubsub.aclose()
            except Exception:
                pass

    async def close(self) -> None:
        await self.r.aclose()


def make_bus(redis_url: str | None) -> EventBus:
    return RedisBus(redis_url) if redis_url else MemoryBus()
