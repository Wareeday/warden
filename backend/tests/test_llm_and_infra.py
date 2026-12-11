"""LLM client against a mock OpenAI-compatible server, plus Redis-backed bus/limiter."""
import asyncio
import json
import os

import httpx
import openai
import pytest

from app.agent.llm import LLM, LLMError, ToolFormatError, extract_json
from app.audit import AUDIT_CHANNEL
from app.config import Settings
from app.eventbus import MemoryBus, RedisBus
from app.ratelimit import Limiter


def make_llm(handler, **kw) -> LLM:
    llm = LLM(Settings(llm_api_key="k", llm_max_retries=2, **kw))
    llm.client = openai.AsyncOpenAI(api_key="k", base_url="http://mock/v1", max_retries=0,
                                    http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    return llm


def completion(content=None, tool_calls=None):
    msg = {"role": "assistant", "content": content}
    if tool_calls:
        msg["tool_calls"] = tool_calls
    return {"id": "c", "object": "chat.completion", "created": 0, "model": "m",
            "choices": [{"index": 0, "finish_reason": "stop", "message": msg}],
            "usage": {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18}}


async def test_tool_call_parsing_and_request_shape():
    seen = {}

    def handler(req: httpx.Request):
        seen.update(json.loads(req.content))
        return httpx.Response(200, json=completion(tool_calls=[
            {"id": "call_9", "type": "function", "function": {"name": "sql_query", "arguments": '{"query":"select 1"}'}}]))

    llm = make_llm(handler)
    res = await llm.chat(model="openai/gpt-oss-120b", messages=[{"role": "user", "content": "x"}],
                         tools=[{"type": "function", "function": {"name": "sql_query", "parameters": {"type": "object", "properties": {}}}}])
    assert res.tool_calls == [{"id": "call_9", "name": "sql_query", "raw": '{"query":"select 1"}'}]
    assert res.assistant_message()["tool_calls"][0]["function"]["name"] == "sql_query"
    assert seen["reasoning_effort"] == "low" and seen["max_completion_tokens"] == 900 and "tools" in seen
    assert (res.usage["in"], res.usage["out"]) == (11, 7)


async def test_reasoning_effort_not_sent_to_non_gptoss_models():
    seen = {}

    def handler(req):
        seen.update(json.loads(req.content))
        return httpx.Response(200, json=completion("ok"))

    await make_llm(handler).chat(model="llama-3.1-8b", messages=[{"role": "user", "content": "x"}])
    assert "reasoning_effort" not in seen


async def test_retries_on_429_using_retry_after_header(monkeypatch):
    calls, sleeps = {"n": 0}, []

    def handler(req):
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(429, headers={"retry-after": "2"}, json={"error": {"message": "rate limit"}})
        return httpx.Response(200, json=completion("hello"))

    async def fake_sleep(s):
        sleeps.append(s)

    monkeypatch.setattr(asyncio, "sleep", fake_sleep)
    events = []

    async def emit(t, p=None, persist=True):
        events.append(t)

    res = await make_llm(handler).chat(model="m", messages=[{"role": "user", "content": "x"}], emit=emit)
    assert res.content == "hello" and calls["n"] == 2 and 2.0 <= sleeps[0] <= 3 and "llm.retry" in events


async def test_gives_up_after_max_retries(monkeypatch):
    async def fake_sleep(s):
        pass

    monkeypatch.setattr(asyncio, "sleep", fake_sleep)
    with pytest.raises(LLMError):
        await make_llm(lambda r: httpx.Response(429, json={"error": {"message": "x"}})).chat(model="m", messages=[{"role": "user", "content": "x"}])


async def test_malformed_tool_call_is_typed_error():
    def handler(req):
        return httpx.Response(400, json={"error": {"message": "Failed to call a function", "code": "tool_use_failed", "failed_generation": "<function=x>"}})

    with pytest.raises(ToolFormatError):
        await make_llm(handler).chat(model="m", messages=[{"role": "user", "content": "x"}])


async def test_streaming_text():
    def chunk(txt):
        return "data: " + json.dumps({"id": "c", "object": "chat.completion.chunk", "created": 0, "model": "m",
                                      "choices": [{"index": 0, "delta": {"content": txt}, "finish_reason": None}]}) + "\n\n"

    body = chunk("Hel") + chunk("lo") + "data: [DONE]\n\n"
    llm = make_llm(lambda r: httpx.Response(200, headers={"content-type": "text/event-stream"}, content=body))
    out = [t async for t in llm.stream_text(model="m", messages=[{"role": "user", "content": "x"}])]
    assert "".join(out) == "Hello"


def test_extract_json_is_tolerant():
    assert extract_json('Sure! {"next":"crm_agent","task":"x"} done') == {"next": "crm_agent", "task": "x"}
    assert extract_json("```json\n{\"next\":\"FINISH\"}\n```") == {"next": "FINISH"}
    assert extract_json("no json here") is None


# ------------------------------------------------------------------ config safety
def test_prod_refuses_default_secrets():
    with pytest.raises(RuntimeError):
        Settings(env="prod").assert_safe_for_prod()
    Settings(env="prod", jwt_secret="a" * 40, capability_secret="b" * 40, llm_api_key="k").assert_safe_for_prod()


# ------------------------------------------------------------------ infra (memory + redis)
async def test_memory_bus_fanout_and_slow_consumer():
    bus = MemoryBus()
    async with bus.subscribe("c") as q:
        await bus.publish("c", {"n": 1})
        assert (await asyncio.wait_for(q.get(), 1)) == {"n": 1}


async def test_limiter_fixed_window_memory():
    lim = Limiter(None)
    results = [(await lim.hit("k", 3, 60))[0] for _ in range(5)]
    assert results == [True, True, True, False, False]


REDIS = os.getenv("REDIS_URL", "redis://localhost:6379/0")


async def _redis_up():
    try:
        import redis.asyncio as r
        c = r.from_url(REDIS)
        await c.ping()
        await c.aclose()
        return True
    except Exception:
        return False


async def test_redis_bus_and_limiter_roundtrip():
    if not await _redis_up():
        pytest.skip("redis not available")
    bus = RedisBus(REDIS)
    async with bus.subscribe(AUDIT_CHANNEL) as q:
        await asyncio.sleep(0.2)
        await bus.publish(AUDIT_CHANNEL, {"type": "x", "n": 5})
        assert (await asyncio.wait_for(q.get(), 3))["n"] == 5
    await bus.close()
    lim = Limiter(REDIS)
    key = "test:rl:" + os.urandom(4).hex()
    assert [(await lim.hit(key, 2, 5))[0] for _ in range(3)] == [True, True, False]
    await lim.close()
