"""Deterministic offline stand-in for the LLM (LLM_MODE=demo).

Lets you run and demo the whole system (RBAC, HITL, guardrails, audit, UI) without any API key or
network. It does NOT understand language: it matches a handful of phrases and issues real tool calls
through the real graph, MCP server and database, so every security control is exercised for real.
"""
from __future__ import annotations

import json
import re

from app.agent.llm import LLMResult

STAGES = r"(lead|qualified|proposal|negotiation|closed[_ ]won|closed[_ ]lost)"


def _tool(n: int, name: str, args: dict) -> LLMResult:
    return LLMResult(content="", tool_calls=[{"id": f"demo_{n}", "name": name, "raw": json.dumps(args)}])


def _md_table(rows: list[dict], cols: list[str] | None = None, limit: int = 12) -> str:
    if not rows:
        return "_No rows._"
    cols = cols or list(rows[0].keys())
    head = "| " + " | ".join(cols) + " |\n|" + "---|" * len(cols)
    body = "\n".join("| " + " | ".join(str(r.get(c, "")) for c in cols) + " |" for r in rows[:limit])
    more = f"\n\n_{len(rows) - limit} more rows not shown._" if len(rows) > limit else ""
    return f"{head}\n{body}{more}"


def _render(content: str) -> str:
    m = re.search(r'<tool_result tool="(\w+)"[^>]*>\n(.*)\n</tool_result>', content, re.S)
    if not m:
        return content if content.startswith("REJECTED") or content.startswith("denied") else "Done."
    tool, body = m.group(1), m.group(2)
    try:
        d = json.loads(body)
    except json.JSONDecodeError:
        return "I received a partial result; please narrow the question."
    if not d.get("ok"):
        return f"I couldn't complete that: **{d.get('error', 'unknown error')}**"
    if tool == "sql_query":
        return f"Query returned {d['row_count']} row(s):\n\n{_md_table(d['rows'])}\n\n`{d['executed_sql']}`"
    if tool == "sql_describe_schema":
        return "\n".join(f"- **{t}**: {', '.join(c)}" for t, c in d["tables"].items())
    if tool == "crm_get_customer":
        c = d["customer"]
        out = f"**{c['name']}** ({c['company']}, {c['segment']}, {c['country']})\n\nDeals:\n\n{_md_table(d['deals'])}\n\nNotes:\n" + "\n".join(f"- {n['body']}" for n in d["notes"])
        return out + (f"\n\n> {d['security_notice']}" if d.get("security_notice") else "")
    if tool == "crm_search_customers":
        return _md_table(d["customers"])
    if tool == "crm_list_deals":
        return _md_table(d["deals"])
    if tool == "erp_list_orders":
        return _md_table(d["orders"])
    if tool == "erp_inventory_status":
        return _md_table(d["products"])
    if tool == "crm_update_deal_stage":
        return f"Done. Deal **#{d['deal_id']} {d['title']}** moved from `{d['old_stage']}` to `{d['new_stage']}` after approval."
    if tool == "crm_add_note":
        return f"Done. Note #{d['note_id']} added to customer {d['customer_id']} after approval."
    if tool == "erp_update_order_status":
        return f"Done. Order #{d['order_id']} changed from `{d['old_status']}` to `{d['new_status']}` after approval."
    if tool == "erp_create_purchase_order":
        return f"Done. Purchase order #{d['purchase_order_id']} created: {d['qty']} x {d['product']} (after approval)."
    return "Done."


class DemoLLM:
    def __init__(self) -> None:
        self.n = 0

    async def chat(self, *, model, messages, tools=None, max_tokens=0, emit=None) -> LLMResult:
        sys = messages[0]["content"]
        if sys.startswith("Classify whether"):
            return LLMResult(content='{"injection": false}')
        if sys.startswith("Route the user's request"):
            return self._route(sys, messages[-1]["content"])
        return self._work(messages)

    # ---------------------------------------------------------------- supervisor
    def _route(self, sys: str, question: str) -> LLMResult:
        q = question.lower()
        offered = re.findall(r"^- (sql_analyst|crm_agent|erp_agent):", sys.split("Findings so far:")[0], re.M)
        done = set(re.findall(r"^- (sql_analyst|crm_agent|erp_agent):", sys.split("Findings so far:")[1], re.M))
        wants = []
        if re.search(r"customer|deal|pipeline|note|prospect", q) and not re.search(r"top customers|revenue", q):
            wants.append("crm_agent")
        if re.search(r"order|stock|inventory|purchase|product|reorder", q):
            wants.append("erp_agent")
        if not wants or re.search(r"revenue|top customers|emails|schema|by stage", q):
            wants.insert(0, "sql_analyst")
        for w in wants:
            if w in offered and w not in done:
                return LLMResult(content=json.dumps({"next": w, "task": question}))
        return LLMResult(content=json.dumps({"next": "FINISH", "task": ""}))

    # ---------------------------------------------------------------- workers
    def _work(self, messages: list[dict]) -> LLMResult:
        last = messages[-1]
        if last["role"] == "tool":
            return LLMResult(content=_render(last["content"]))
        text = messages[1]["content"]
        q = text.split("Original user request:")[-1].strip().lower()
        self.n += 1
        n = self.n
        agent = re.search(r"You are the (\w+)", messages[0]["content"])
        dom = {"sql_analyst": "sql", "crm_agent": "crm", "erp_agent": "erp"}.get(agent[1] if agent else "", "sql")
        # in a multi-domain request each specialist only does its own part
        multi = bool(re.search(r"customer|deal|pipeline|note", q)) and bool(re.search(r"order|stock|inventory|purchase|product|reorder", q))

        def ok(d: str) -> bool:
            return (not multi) or d == dom

        if ok("crm") and (m := re.search(rf"(?:move|set|change|mark)\s+deal\s+#?(\d+)\s+(?:to|as)\s+{STAGES}", q)):
            return _tool(n, "crm_update_deal_stage", {"deal_id": int(m[1]), "new_stage": m[2].replace(" ", "_")})
        if ok("crm") and (m := re.search(r"add (?:a )?note to customer\s+#?(\d+)\s*[:,-]?\s*(.+)", text, re.I)):
            return _tool(n, "crm_add_note", {"customer_id": int(m[1]), "body": m[2].strip()[:900]})
        if ok("erp") and (m := re.search(r"purchase order for\s+(\d+)\s+units? of product\s+#?(\d+)", q)):
            return _tool(n, "erp_create_purchase_order", {"product_id": int(m[2]), "qty": int(m[1])})
        if ok("erp") and (m := re.search(r"(cancel|ship|deliver|mark .* paid)\s+order\s+#?(\d+)", q)):
            status = {"cancel": "cancelled", "ship": "shipped", "deliver": "delivered"}.get(m[1], "paid")
            return _tool(n, "erp_update_order_status", {"order_id": int(m[2]), "status": status})
        if ok("crm") and (m := re.search(r"customer\s+#?(\d+)", q)):
            return _tool(n, "crm_get_customer", {"customer_id": int(m[1])})
        if ok("crm") and (m := re.search(r"(?:find|search)\s+customers?\s+(?:named\s+|called\s+)?(.+)", q)):
            return _tool(n, "crm_search_customers", {"query": m[1].strip(" ?.")})
        if ok("erp") and re.search(r"low stock|reorder|inventory|running low", q):
            return _tool(n, "erp_inventory_status", {"low_stock_only": "low" in q or "reorder" in q})
        if ok("erp") and "orders" in q and "revenue" not in q:
            st = re.search(r"(pending|paid|shipped|delivered|cancelled)", q)
            return _tool(n, "erp_list_orders", {"status": st[1]} if st else {})
        if ok("crm") and re.search(r"\bdeals\b", q) and "by stage" not in q:
            st = re.search(STAGES, q)
            return _tool(n, "crm_list_deals", {"stage": st[1].replace(" ", "_")} if st else {})
        if "email" in q:
            return _tool(n, "sql_query", {"query": "SELECT name, company, email FROM customers ORDER BY name"})
        if re.search(r"by stage|pipeline", q):
            return _tool(n, "sql_query", {"query": "SELECT stage, count(*) AS deals, sum(amount) AS total_usd FROM deals GROUP BY stage ORDER BY total_usd DESC"})
        if re.search(r"revenue|top customers|top \d+ customers", q):
            return _tool(n, "sql_query", {"query": "SELECT c.name, c.company, round(sum(o.total),0) AS revenue_usd FROM orders o JOIN customers c ON c.id=o.customer_id WHERE o.status <> 'cancelled' GROUP BY c.name, c.company ORDER BY revenue_usd DESC LIMIT 5"})
        if "schema" in q or "tables" in q:
            return _tool(n, "sql_describe_schema", {})
        return LLMResult(content="Demo mode understands: revenue/top customers, deals by stage, low stock, show customer N, "
                                 "move deal N to <stage>, add note to customer N: <text>, purchase order for N units of product M, cancel order N.")

    # ---------------------------------------------------------------- synthesis
    async def stream_text(self, *, model, messages, max_tokens=0, emit=None):
        body = messages[-1]["content"].split("Findings:\n", 1)[-1]
        for part in re.split(r"(?=\n\[)", "\n" + body):
            text = re.sub(r"^\n?\[[a-z_]+\]\s*", "", part)
            if text.strip():
                yield text.strip() + "\n\n"
