"""Fixed-window counters (rate limits + injection strikes). Redis if configured, else in-process."""
from __future__ import annotations

import time


class Limiter:
    def __init__(self, redis_url: str | None = None) -> None:
        self._mem: dict[str, tuple[int, float]] = {}
        self.r = None
        if redis_url:
            import redis.asyncio as aioredis

            self.r = aioredis.from_url(redis_url, decode_responses=True)

    async def incr(self, key: str, window: int) -> int:
        if self.r is not None:
            try:
                n = await self.r.incr(key)
                if n == 1:
                    await self.r.expire(key, window)
                return int(n)
            except Exception:  # Redis down -> degrade to local counting rather than failing requests
                pass
        now = time.monotonic()
        count, reset = self._mem.get(key, (0, now + window))
        if now >= reset:
            count, reset = 0, now + window
        count += 1
        self._mem[key] = (count, reset)
        return count

    async def get(self, key: str) -> int:
        if self.r is not None:
            try:
                v = await self.r.get(key)
                return int(v) if v else 0
            except Exception:
                pass
        count, reset = self._mem.get(key, (0, 0.0))
        return count if time.monotonic() < reset else 0

    async def hit(self, key: str, limit: int, window: int = 60) -> tuple[bool, int]:
        n = await self.incr(key, window)
        return n <= limit, max(0, limit - n)

    async def close(self) -> None:
        if self.r is not None:
            await self.r.aclose()
