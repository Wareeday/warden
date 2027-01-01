"""AST-based SQL guard for the free-form `sql_query` tool.

Strategy (deny by default):
  * parse with sqlglot (Postgres dialect); exactly ONE statement; root must be SELECT/UNION;
  * walk the tree: no DML/DDL/COPY/SET/INTO/FOR UPDATE nodes anywhere (CTEs & subqueries included);
  * every table must be a plain identifier in the caller's allowlist (no schemas, no catalogs, no
    table functions like generate_series);
  * unknown ("anonymous") functions must be on a small allowlist -> pg_sleep, pg_read_file,
    set_config, dblink, lo_import... are rejected without maintaining an ever-growing denylist;
  * roles without pii:read may not reference PII columns or use a bare `*` over a PII table;
  * LIMIT is forced; and we execute the RE-SERIALISED AST, never the original text.
Postgres-side controls (read-only txn, statement_timeout, SET LOCAL ROLE with column grants) are
the second wall; see mcp_server/server.py.
"""
from __future__ import annotations

import sqlglot
from sqlglot import exp
from sqlglot.errors import SqlglotError

from app.security.rbac import ALL_PII_COLUMN_NAMES, PII_COLUMNS

MAX_SQL_CHARS = 2000
MAX_AST_NODES = 800
MAX_JOINS = 5

FORBIDDEN_NODES = tuple(
    getattr(exp, n)
    for n in (
        "Insert", "Update", "Delete", "Drop", "Create", "Alter", "Command", "Merge", "Into", "Lock",
        "Set", "Copy", "TruncateTable", "Transaction", "Grant", "Pragma", "Use", "Show", "Describe",
    )
    if hasattr(exp, n)
)

# Typed functions that reveal server/session internals (sqlglot models them natively, so the anonymous
# allowlist alone would let them through), plus the bare keywords Postgres treats as functions.
FORBIDDEN_FUNC_TYPES = tuple(
    getattr(exp, n)
    for n in ("CurrentVersion", "CurrentUser", "SessionUser", "CurrentDatabase", "CurrentSchema", "CurrentCatalog")
    if hasattr(exp, n)
)
FORBIDDEN_BARE_COLUMNS = frozenset({"user", "current_user", "session_user", "current_role", "current_schema", "current_catalog"})

# Anonymous (non-typed) functions that are safe in read-only analytics. Typed functions that
# sqlglot models natively (COUNT, SUM, DATE_TRUNC, COALESCE, CAST ...) are allowed implicitly.
SAFE_ANON_FUNCS = frozenset(
    {
        "lower", "upper", "initcap", "length", "char_length", "trim", "ltrim", "rtrim", "replace",
        "left", "right", "concat", "concat_ws", "split_part", "to_char", "date_part", "age",
        "abs", "ceil", "ceiling", "floor", "round", "trunc", "mod", "power", "sqrt", "sign",
        "greatest", "least", "coalesce", "nullif", "string_agg", "array_agg", "bool_and", "bool_or",
        "row_number", "rank", "dense_rank", "ntile", "lag", "lead", "first_value", "last_value",
        "percentile_cont", "percentile_disc", "stddev", "variance", "date_trunc", "extract",
    }
)


class SqlRejected(Exception):
    """Raised with a short, model-readable reason (never leaks internals)."""


def _cte_names(tree: exp.Expression) -> set[str]:
    return {c.alias_or_name.lower() for c in tree.find_all(exp.CTE)}


def validate_and_rewrite(
    sql: str, *, allowed_tables: frozenset[str] | set[str], pii_allowed: bool, max_rows: int = 50
) -> str:
    if max_rows < 1:
        raise ValueError("max_rows must be positive")
    if not isinstance(sql, str) or not sql.strip():
        raise SqlRejected("empty query")
    if len(sql) > MAX_SQL_CHARS or "\x00" in sql:
        raise SqlRejected(f"query too long (max {MAX_SQL_CHARS} chars)")

    try:
        statements = [s for s in sqlglot.parse(sql, read="postgres") if s is not None]
    except SqlglotError as e:
        raise SqlRejected(f"could not parse SQL: {str(e).splitlines()[0][:120]}") from e
    if len(statements) != 1:
        raise SqlRejected("exactly one statement is allowed")
    tree = statements[0]
    while isinstance(tree, exp.Subquery) and tree.this is not None and not tree.args.get("alias"):
        tree = tree.this  # unwrap "(SELECT ...)"

    if not isinstance(tree, (exp.Select, exp.Union, exp.Intersect, exp.Except)):
        raise SqlRejected("only SELECT queries are allowed")

    nodes = list(tree.walk())
    if len(nodes) > MAX_AST_NODES:
        raise SqlRejected("query too complex")
    if sum(1 for _ in tree.find_all(exp.Join)) > MAX_JOINS:
        raise SqlRejected(f"too many joins (max {MAX_JOINS})")

    for node in nodes:
        n = node[0] if isinstance(node, tuple) else node
        if isinstance(n, FORBIDDEN_NODES):
            raise SqlRejected(f"{type(n).__name__.upper()} is not allowed")

    # ---- tables -----------------------------------------------------------------------------
    ctes = _cte_names(tree)
    used_tables: set[str] = set()
    for t in tree.find_all(exp.Table):
        if not isinstance(t.this, exp.Identifier):
            raise SqlRejected("table functions / computed sources are not allowed")
        if t.args.get("catalog") or (t.args.get("db") and t.db.lower() != "public"):
            raise SqlRejected("schema-qualified tables are not allowed")
        name = t.name.lower()
        if name in ctes:
            continue
        if name.startswith("pg_") or name == "information_schema":
            raise SqlRejected("system catalogs are not allowed")
        if name not in allowed_tables:
            raise SqlRejected(f"table '{name}' is not available for your role")
        used_tables.add(name)

    # ---- functions --------------------------------------------------------------------------
    for fn in tree.find_all(exp.Anonymous):
        if str(fn.name).lower() not in SAFE_ANON_FUNCS:
            raise SqlRejected(f"function '{fn.name}' is not allowed")
    for fn in tree.find_all(exp.Func):
        if isinstance(fn, FORBIDDEN_FUNC_TYPES):
            raise SqlRejected(f"function '{type(fn).__name__}' is not allowed")
    for col in tree.find_all(exp.Column):
        if not col.table and col.name.lower() in FORBIDDEN_BARE_COLUMNS:
            raise SqlRejected(f"'{col.name}' is not allowed")
    for dot in tree.find_all(exp.Dot):  # schema.function(...) style calls
        if isinstance(dot.expression, exp.Func):
            raise SqlRejected("qualified function calls are not allowed")

    # ---- PII --------------------------------------------------------------------------------
    if not pii_allowed:
        for col in tree.find_all(exp.Column):
            if isinstance(col.this, exp.Identifier) and col.name.lower() in ALL_PII_COLUMN_NAMES:
                raise SqlRejected(f"column '{col.name}' is restricted (requires pii:read)")
        for star in tree.find_all(exp.Star):
            if isinstance(star.parent, exp.Count):
                continue  # COUNT(*) is fine
            if any(t in PII_COLUMNS for t in used_tables):
                raise SqlRejected("SELECT * over a table with PII is not allowed; list columns explicitly")

    # ---- forced LIMIT -----------------------------------------------------------------------
    limit = tree.args.get("limit")
    current = None
    if limit is not None and isinstance(limit.expression, exp.Literal) and limit.expression.is_int:
        current = int(limit.expression.name)
    if current is None or current > max_rows:
        tree = tree.limit(max_rows)

    return tree.sql(dialect="postgres")
