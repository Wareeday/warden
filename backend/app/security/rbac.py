"""Role-based access control: roles -> permissions, table allowlists, PII columns, risk policy.

This module is the single source of truth. It is consulted in three independent places:
  1. the agent (which tools the LLM is even *shown*),
  2. the graph's tool executor (re-check before every call),
  3. the MCP server (re-check against the DB before every execution).
"""
from __future__ import annotations

from dataclasses import dataclass, field

ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "viewer": frozenset({"sql:read"}),
    "analyst": frozenset({"sql:read", "crm:read", "erp:read"}),
    "sales_rep": frozenset({"sql:read", "crm:read", "crm:write", "erp:read", "pii:read"}),
    "manager": frozenset(
        {"sql:read", "crm:read", "crm:write", "erp:read", "erp:write", "pii:read", "approvals:decide"}
    ),
    "admin": frozenset(
        {
            "sql:read", "crm:read", "crm:write", "erp:read", "erp:write",
            "pii:read", "approvals:decide", "audit:read",
        }
    ),
}

ALL_BUSINESS_TABLES = frozenset(
    {"customers", "deals", "crm_notes", "products", "orders", "order_items", "purchase_orders"}
)

# Tables the free-form SQL tool may touch, per role. users/approvals/audit_log/runs are NEVER queryable.
SQL_TABLES: dict[str, frozenset[str]] = {
    "viewer": frozenset({"products"}),
    "analyst": frozenset({"products", "orders", "order_items", "deals", "customers"}),
    "sales_rep": frozenset({"products", "orders", "order_items", "deals", "customers", "crm_notes"}),
    "manager": ALL_BUSINESS_TABLES,
    "admin": ALL_BUSINESS_TABLES,
}

# Column inventory (also used to show the model only what it may see). Kept in sync with
# migrations/001_init.sql by tests/test_integration.py::test_schema_matches_migration.
SCHEMA: dict[str, list[str]] = {
    "customers": ["id", "name", "company", "segment", "country", "owner_id", "created_at", "email", "phone"],
    "deals": ["id", "customer_id", "title", "amount", "stage", "owner_id", "close_date", "updated_at"],
    "crm_notes": ["id", "customer_id", "author", "body", "created_at"],
    "products": ["id", "sku", "name", "price", "cost", "stock", "reorder_level"],
    "orders": ["id", "customer_id", "status", "total", "created_at"],
    "order_items": ["id", "order_id", "product_id", "qty", "unit_price"],
    "purchase_orders": ["id", "product_id", "qty", "status", "created_by", "created_at"],
}
PII_COLUMNS: dict[str, frozenset[str]] = {"customers": frozenset({"email", "phone"})}
ALL_PII_COLUMN_NAMES = frozenset(c for cols in PII_COLUMNS.values() for c in cols)


@dataclass(frozen=True)
class Principal:
    id: int
    email: str
    role: str
    name: str = ""
    perms: frozenset[str] = field(default_factory=frozenset)

    @classmethod
    def from_user(cls, row: dict) -> Principal:
        role = row["role"]
        return cls(
            id=row["id"], email=row["email"], role=role, name=row.get("name", ""),
            perms=ROLE_PERMISSIONS.get(role, frozenset()),
        )

    def can(self, perm: str) -> bool:
        return perm in self.perms

    def public(self) -> dict:
        return {"id": self.id, "email": self.email, "role": self.role, "name": self.name}


def visible_columns(table: str, pii_ok: bool) -> list[str]:
    cols = SCHEMA[table]
    if pii_ok:
        return cols
    return [c for c in cols if c not in PII_COLUMNS.get(table, frozenset())]


# --------------------------------------------------------------------------- risk & approvals
RISK_ORDER = {"low": 0, "medium": 1, "high": 2}


def risk_for(tool: str, args: dict) -> str:
    """Deterministic, code-defined risk. The LLM never decides how risky its own action is."""
    if tool == "crm_add_note":
        return "low"
    if tool == "crm_update_deal_stage":
        return "high" if args.get("new_stage") in {"closed_won", "closed_lost"} else "medium"
    if tool == "erp_update_order_status":
        return "high" if args.get("status") == "cancelled" else "medium"
    if tool == "erp_create_purchase_order":
        qty = int(args.get("qty", 0) or 0)
        return "high" if qty > 100 else "medium"
    return "high"  # unknown write == most restrictive


def can_decide(approver: Principal, requester_id: int, risk: str, *, allow_self: bool) -> tuple[bool, str]:
    if not approver.can("approvals:decide"):
        return False, "role lacks approvals:decide"
    if approver.id == requester_id:
        if risk == "high":
            return False, "high-risk actions require a different approver (four-eyes principle)"
        if not allow_self:
            return False, "self-approval is disabled"
    return True, "ok"
