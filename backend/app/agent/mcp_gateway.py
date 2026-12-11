"""MCP client wrapper: owns the connection in ONE background task (anyio-safe), restarts on failure,
and exposes compact OpenAI-style tool schemas with the hidden `auth_token` argument removed."""
from __future__ import annotations

import asyncio
import json
import logging
import os
import sys
from pathlib import Path

from mcp.client.client import Client
from mcp.client.stdio import StdioServerParameters

from app.config import Settings

log = logging.getLogger("copilot.gateway")
BACKEND_DIR = Path(__file__).resolve().parents[2]
HIDDEN_ARGS = {"auth_token"}


def compact_schema(schema: dict) -> dict:
    """Strip titles + hidden args: every token counts on a free-tier TPM budget."""

    def walk(x):
        if isinstance(x, dict):
            return {k: walk(v) for k, v in x.items() if k != "title"}
        if isinstance(x, list):
            return [walk(i) for i in x]
        return x

    s = walk(schema)
    props = {k: v for k, v in (s.get("properties") or {}).items() if k not in HIDDEN_ARGS}
    out = {"type": "object", "properties": props}
    req = [r for r in s.get("required", []) if r not in HIDDEN_ARGS]
    if req:
        out["required"] = req
    return out


class MCPGateway:
    def __init__(self, settings: Settings):
        self.s = settings
        self.client: Client | None = None
        self._tools: dict[str, dict] = {}
        self._task: asyncio.Task | None = None
        self._ready = asyncio.Event()
        self._stop = asyncio.Event()
        self._lock = asyncio.Lock()
        self._error: Exception | None = None

    def _target(self):
        if self.s.mcp_transport == "http":
            return self.s.mcp_url
        keep = ("PATH", "HOME", "LANG", "LC_ALL", "SSL_CERT_FILE", "PYTHONPATH", "VIRTUAL_ENV")
        env = {k: os.environ[k] for k in keep if k in os.environ}
        # Least privilege: the tool server gets the DB + capability secret, never the LLM key or login secret.
        env.update(
            DATABASE_URL=self.s.database_url, CAPABILITY_SECRET=self.s.capability_secret,
            MCP_MAX_ROWS=str(self.s.mcp_max_rows), MAX_RESULT_CHARS=str(self.s.max_result_chars),
            ENV=self.s.env, PYTHONUNBUFFERED="1", MCP_SERVER_TRANSPORT="stdio",
        )
        for k, v in (("SQL_ROLE_PII", self.s.sql_role_pii), ("SQL_ROLE_NOPII", self.s.sql_role_nopii)):
            if v:
                env[k] = v
        return StdioServerParameters(command=sys.executable, args=["-m", "app.mcp_server"], env=env, cwd=str(BACKEND_DIR))

    async def _runner(self):
        try:
            async with Client(self._target()) as client:
                listing = await client.list_tools()
                self._tools = {
                    t.name: {"type": "function", "function": {
                        "name": t.name, "description": (t.description or "").strip().split("\n")[0][:220],
                        "parameters": compact_schema(t.input_schema)}}
                    for t in listing.tools
                }
                self.client = client
                self._ready.set()
                await self._stop.wait()
        except Exception as e:  # noqa: BLE001
            self._error = e
            log.exception("MCP connection ended")
        finally:
            self.client = None
            self._ready.set()

    async def start(self):
        async with self._lock:
            if self._task and not self._task.done() and self.client:
                return
            self._ready, self._stop, self._error = asyncio.Event(), asyncio.Event(), None
            self._task = asyncio.create_task(self._runner())
            await asyncio.wait_for(self._ready.wait(), timeout=45)
            if self.client is None:
                raise RuntimeError(f"could not start MCP server: {self._error!r}")

    async def stop(self):
        self._stop.set()
        if self._task:
            try:
                await asyncio.wait_for(self._task, timeout=10)
            except Exception:  # noqa: BLE001
                self._task.cancel()

    def schemas(self, names: list[str]) -> list[dict]:
        return [self._tools[n] for n in names if n in self._tools]

    def tool_names(self) -> list[str]:
        return sorted(self._tools)

    async def call(self, name: str, args: dict, token: str) -> dict:
        payload = {k: v for k, v in args.items() if k not in HIDDEN_ARGS}  # never trust a model-supplied token
        payload["auth_token"] = token
        for attempt in (0, 1):
            try:
                if self.client is None:
                    await self.start()
                res = await self.client.call_tool(name, payload, read_timeout_seconds=30)
                text = res.content[0].text if res.content else "{}"
                try:
                    data = json.loads(text)
                except json.JSONDecodeError:
                    data = {"ok": False, "error": text[:300]}
                if res.is_error and data.get("ok") is not False:
                    data = {"ok": False, "error": str(text)[:300]}
                return data
            except Exception:  # noqa: BLE001
                log.warning("MCP call failed (attempt %s)", attempt, exc_info=True)
                if attempt == 1:
                    return {"ok": False, "error": "tool backend unavailable"}
                await self.stop()
                self.client = None
                await self.start()
        return {"ok": False, "error": "tool backend unavailable"}
