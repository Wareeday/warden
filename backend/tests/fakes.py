"""Deterministic stand-in for the LLM so the whole graph can be tested without network or API keys."""
import json

from app.agent.llm import LLMResult


class FakeLLM:
    def __init__(self):
        self.n = 0
        self.seen_tools: list[list[str]] = []

    def _call(self, name: str, args: dict) -> LLMResult:
        self.n += 1
        return LLMResult(content="", tool_calls=[{"id": f"call_{self.n}", "name": name, "raw": json.dumps(args)}])

    async def chat(self, *, model, messages, tools=None, max_tokens=0, emit=None):
        sys_prompt = messages[0]["content"]
        if sys_prompt.startswith("Route the user's request"):
            q = messages[-1]["content"].lower()
            if "(none yet)" not in sys_prompt:
                nxt = "FINISH"
            elif "top deals" in q or "emails" in q:
                nxt = "sql_analyst"
            elif "deal" in q or "customer" in q or "hijack" in q:
                nxt = "crm_agent"
            elif "stock" in q or "inventory" in q:
                nxt = "erp_agent"
            else:
                nxt = "sql_analyst"
            return LLMResult(content=json.dumps({"next": nxt, "task": messages[-1]["content"]}))
        self.seen_tools.append([t["function"]["name"] for t in (tools or [])])
        last = messages[-1]
        q = messages[1]["content"].lower()
        if last["role"] == "tool":
            return LLMResult(content=f"DONE: {last['content'][:400]}")
        if "hijack" in q:  # a compromised model tries a tool it was never given
            return self._call("crm_update_deal_stage", {"deal_id": 1, "new_stage": "closed_won"})
        if "move deal" in q:
            return self._call("crm_update_deal_stage", {"deal_id": "1", "new_stage": "negotiation"})  # str id on purpose
        if "show customer" in q:
            return self._call("crm_get_customer", {"customer_id": 3})
        if "emails" in q:
            return self._call("sql_query", {"query": "SELECT name, email FROM customers"})
        if "top deals" in q:
            return self._call("sql_query", {"query": "SELECT stage, count(*) AS n, sum(amount) AS total FROM deals GROUP BY stage ORDER BY total DESC"})
        if "low stock" in q:
            return self._call("erp_inventory_status", {"low_stock_only": True})
        return LLMResult(content="I do not know how to do that.")

    async def stream_text(self, *, model, messages, max_tokens=0, emit=None):
        for piece in ["combined ", "answer"]:
            yield piece
