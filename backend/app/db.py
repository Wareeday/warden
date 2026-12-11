"""Async Postgres pools (psycopg3). Tuned for Neon/Supabase poolers + auto-suspend."""
from __future__ import annotations

from psycopg.rows import dict_row
from psycopg_pool import AsyncConnectionPool


async def open_pool(url: str, *, min_size: int = 1, max_size: int = 6) -> AsyncConnectionPool:
    pool = AsyncConnectionPool(
        url,
        min_size=min_size,
        max_size=max_size,
        open=False,
        timeout=30,  # Neon free compute can take a few seconds to wake up
        max_idle=240,  # recycle before the serverless compute suspends (~5 min)
        check=AsyncConnectionPool.check_connection,  # evict dead connections transparently
        kwargs={
            "autocommit": True,
            "prepare_threshold": None,  # pgbouncer / transaction-pooler safe
            "row_factory": dict_row,
        },
    )
    await pool.open(wait=True)
    return pool
