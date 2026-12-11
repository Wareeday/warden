"""Tool catalogue shared by the agent and the MCP server (permissions, domain, read/write)."""
from __future__ import annotations

from dataclasses import dataclass

from app.security.rbac import ROLE_PERMISSIONS


@dataclass(frozen=True)
class ToolSpec:
    name: str
    domain: str  # sql | crm | erp
    permission: str
    write: bool = False


_SPECS = [
    ToolSpec("sql_describe_schema", "sql", "sql:read"),
    ToolSpec("sql_query", "sql", "sql:read"),
    ToolSpec("crm_search_customers", "crm", "crm:read"),
    ToolSpec("crm_get_customer", "crm", "crm:read"),
    ToolSpec("crm_list_deals", "crm", "crm:read"),
    ToolSpec("crm_update_deal_stage", "crm", "crm:write", write=True),
    ToolSpec("crm_add_note", "crm", "crm:write", write=True),
    ToolSpec("erp_list_orders", "erp", "erp:read"),
    ToolSpec("erp_inventory_status", "erp", "erp:read"),
    ToolSpec("erp_update_order_status", "erp", "erp:write", write=True),
    ToolSpec("erp_create_purchase_order", "erp", "erp:write", write=True),
]
TOOLS: dict[str, ToolSpec] = {s.name: s for s in _SPECS}

# specialist agent -> tool domain
WORKERS: dict[str, str] = {"sql_analyst": "sql", "crm_agent": "crm", "erp_agent": "erp"}


def tools_allowed(role: str, domain: str) -> list[str]:
    perms = ROLE_PERMISSIONS.get(role, frozenset())
    return [s.name for s in _SPECS if s.domain == domain and s.permission in perms]


def workers_for(role: str) -> dict[str, str]:
    """Specialists this role may be routed to (>=1 permitted tool)."""
    return {w: d for w, d in WORKERS.items() if tools_allowed(role, d)}


# ---------------------------------------------------------------------------------------------
# WRITE tools: all parameters are required and strictly typed. The agent normalises arguments with
# `normalize_write_args` BEFORE hashing/approval, so the hash bound into the capability token is
# byte-identical to what the MCP server recomputes from the arguments it receives.
WRITE_ARG_TYPES: dict[str, dict[str, type]] = {
    "crm_update_deal_stage": {"deal_id": int, "new_stage": str},
    "crm_add_note": {"customer_id": int, "body": str},
    "erp_update_order_status": {"order_id": int, "status": str},
    "erp_create_purchase_order": {"product_id": int, "qty": int},
}


def normalize_write_args(tool: str, args: dict) -> dict:
    spec = WRITE_ARG_TYPES.get(tool)
    if spec is None:
        raise ValueError(f"{tool} is not a write tool")
    out: dict = {}
    for key, typ in spec.items():
        if key not in args or args[key] is None:
            raise ValueError(f"missing required argument '{key}'")
        val = args[key]
        if typ is int:
            if isinstance(val, bool):
                raise ValueError(f"'{key}' must be an integer")
            try:
                out[key] = int(val)
            except (TypeError, ValueError) as e:
                raise ValueError(f"'{key}' must be an integer") from e
        else:
            if not isinstance(val, str):
                raise ValueError(f"'{key}' must be a string")
            out[key] = val
    return out
