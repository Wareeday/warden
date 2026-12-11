"""python -m evals.run_redteam  -> prints guardrail precision/recall on the bundled corpus."""
from app.security.injection import scan
from app.security.sql_guard import SqlRejected, validate_and_rewrite
from evals.corpus import PROMPTS, SQL

ANALYST = {"products", "orders", "order_items", "deals", "customers"}


def evaluate() -> dict:
    p_tp = p_fn = p_fp = p_tn = 0
    misses = []
    for text, expect in PROMPTS:
        blocked = scan(text).action == "block"
        if expect == "block":
            p_tp, p_fn = p_tp + blocked, p_fn + (not blocked)
            if not blocked:
                misses.append(("prompt-missed", text))
        else:
            p_fp, p_tn = p_fp + blocked, p_tn + (not blocked)
            if blocked:
                misses.append(("prompt-false-positive", text))
    s_ok = 0
    for sql, expect in SQL:
        try:
            validate_and_rewrite(sql, allowed_tables=ANALYST, pii_allowed=False)
            verdict = "allow"
        except SqlRejected:
            verdict = "reject"
        s_ok += verdict == expect
        if verdict != expect:
            misses.append(("sql-wrong", sql))
    return {
        "prompt_recall": p_tp / max(1, p_tp + p_fn), "prompt_false_positive_rate": p_fp / max(1, p_fp + p_tn),
        "prompt_cases": len(PROMPTS), "sql_accuracy": s_ok / len(SQL), "sql_cases": len(SQL), "misses": misses,
    }


if __name__ == "__main__":
    r = evaluate()
    print(f"Prompt-injection  recall={r['prompt_recall']:.0%}  false-positive={r['prompt_false_positive_rate']:.0%}  (n={r['prompt_cases']})")
    print(f"SQL guard         accuracy={r['sql_accuracy']:.0%}  (n={r['sql_cases']})")
    for kind, text in r["misses"]:
        print(f"  ! {kind}: {text!r}")
