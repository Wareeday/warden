"""Thin, provider-agnostic LLM client over the OpenAI-compatible Chat Completions API.

Works with Groq (default), OpenRouter, Cerebras, Together... Only `LLM_BASE_URL`, `LLM_API_KEY` and
model names change. Handles the things that bite on free tiers: 429/413 TPM limits (retry with the
server-suggested wait), malformed tool calls, and a process-wide concurrency cap.
"""
from __future__ import annotations

import asyncio
import json
import re
import time
from collections.abc import AsyncIterator
from dataclasses import dataclass, field

import openai

from app.config import Settings


class LLMError(Exception):
    pass


class ToolFormatError(LLMError):
    """Model produced an unparseable tool call (Groq: `tool_use_failed`)."""


@dataclass
class LLMResult:
    content: str
    tool_calls: list[dict] = field(default_factory=list)  # [{"id","name","raw"}]
    usage: dict = field(default_factory=dict)
    model: str = ""
    ms: int = 0

    def assistant_message(self) -> dict:
        msg: dict = {"role": "assistant", "content": self.content or ""}
        if self.tool_calls:
            msg["tool_calls"] = [
                {"id": t["id"], "type": "function", "function": {"name": t["name"], "arguments": t["raw"] or "{}"}}
                for t in self.tool_calls
            ]
        return msg


def extract_json(text: str) -> dict | None:
    """Tolerant JSON object extraction (models sometimes wrap JSON in prose or code fences)."""
    if not text:
        return None
    for candidate in (text, *re.findall(r"\{.*?\}", text, flags=re.DOTALL)):
        try:
            obj = json.loads(candidate)
            if isinstance(obj, dict):
                return obj
        except json.JSONDecodeError:
            continue
    return None


def _retry_after(e: openai.APIStatusError, attempt: int) -> float:
    hdr = getattr(getattr(e, "response", None), "headers", {}) or {}
    for key in ("retry-after", "retry-after-ms"):
        if key in hdr:
            try:
                v = float(hdr[key])
                return v / 1000 if key.endswith("ms") else v
            except ValueError:
                pass
    m = re.search(r"try again in ([\d.]+)\s*(ms|s|m)", str(e), re.IGNORECASE)
    if m:
        v = float(m.group(1))
        return v / 1000 if m.group(2).lower() == "ms" else v * (60 if m.group(2).lower() == "m" else 1)
    return min(2.0 ** (attempt + 1), 20.0)


class LLM:
    def __init__(self, settings: Settings):
        self.s = settings
        self.client = openai.AsyncOpenAI(
            api_key=settings.llm_api_key or "missing", base_url=settings.llm_base_url, max_retries=0, timeout=60
        )
        self._sem = asyncio.Semaphore(settings.llm_concurrency)

    def _extra(self, model: str) -> dict:
        if self.s.llm_reasoning_effort and model.startswith("openai/gpt-oss"):
            return {"reasoning_effort": self.s.llm_reasoning_effort}
        return {}

    async def _with_retries(self, fn, emit=None):
        for attempt in range(self.s.llm_max_retries + 1):
            try:
                return await fn()
            except openai.BadRequestError as e:
                if getattr(e, "code", None) == "tool_use_failed" or "failed_generation" in str(e) or "tool_use_failed" in str(e):
                    raise ToolFormatError(str(e)[:200]) from e
                raise LLMError(f"bad request: {str(e)[:200]}") from e
            except (openai.RateLimitError, openai.InternalServerError, openai.APIConnectionError,
                    openai.APITimeoutError) as e:
                if attempt >= self.s.llm_max_retries:
                    raise LLMError(f"LLM unavailable after retries: {type(e).__name__}") from e
                wait = _retry_after(e, attempt) if isinstance(e, openai.APIStatusError) else 2.0 * (attempt + 1)
                wait = min(wait + 0.25, 25.0)
                if emit:
                    await emit("llm.retry", {"reason": type(e).__name__, "wait_s": round(wait, 1), "attempt": attempt + 1}, persist=False)
                await asyncio.sleep(wait)
            except openai.APIStatusError as e:
                if e.status_code == 413 and attempt < self.s.llm_max_retries:  # free-tier TPM window
                    await asyncio.sleep(min(_retry_after(e, attempt), 20))
                    continue
                raise LLMError(f"LLM error {e.status_code}: {str(e)[:200]}") from e
        raise LLMError("unreachable")

    async def chat(self, *, model: str, messages: list[dict], tools: list[dict] | None = None,
                   max_tokens: int = 900, emit=None) -> LLMResult:
        kwargs = dict(model=model, messages=messages, max_completion_tokens=max_tokens, temperature=0,
                      extra_body=self._extra(model))
        if tools:
            kwargs["tools"] = tools
        t0 = time.perf_counter()
        async with self._sem:
            resp = await self._with_retries(lambda: self.client.chat.completions.create(**kwargs), emit)
        msg = resp.choices[0].message
        calls = [{"id": t.id, "name": t.function.name, "raw": t.function.arguments or "{}"} for t in (msg.tool_calls or [])]
        usage = {"in": getattr(resp.usage, "prompt_tokens", 0), "out": getattr(resp.usage, "completion_tokens", 0)}
        res = LLMResult(content=msg.content or "", tool_calls=calls, usage=usage, model=model,
                        ms=int((time.perf_counter() - t0) * 1000))
        if emit:
            await emit("llm.call", {"model": model, "ms": res.ms, "tokens_in": usage["in"], "tokens_out": usage["out"],
                                    "tool_calls": [c["name"] for c in calls]})
        return res

    async def stream_text(self, *, model: str, messages: list[dict], max_tokens: int = 800, emit=None) -> AsyncIterator[str]:
        kwargs = dict(model=model, messages=messages, max_completion_tokens=max_tokens, temperature=0, stream=True,
                      extra_body=self._extra(model))
        async with self._sem:
            stream = await self._with_retries(lambda: self.client.chat.completions.create(**kwargs), emit)
            async for chunk in stream:
                if chunk.choices and chunk.choices[0].delta and chunk.choices[0].delta.content:
                    yield chunk.choices[0].delta.content
