export const API = process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000";
const KEY = "warden.session";

export type User = { id: number; email: string; role: string; name: string };
export type Session = { token: string; user: User; permissions: string[] };

// sessionStorage: cleared when the tab closes and not shared across tabs. For a stricter setup move the
// token into an httpOnly cookie via a Next.js route handler (see docs/SECURITY.md).
export const getSession = (): Session | null => {
  if (typeof window === "undefined") return null;
  try {
    return JSON.parse(sessionStorage.getItem(KEY) ?? "null");
  } catch {
    return null;
  }
};
export const setSession = (s: Session) => sessionStorage.setItem(KEY, JSON.stringify(s));
export const clearSession = () => sessionStorage.removeItem(KEY);

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

async function detail(res: Response): Promise<string> {
  try {
    const j = await res.json();
    return typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail ?? j);
  } catch {
    return res.statusText;
  }
}

function headers(json = true): HeadersInit {
  const s = getSession();
  return { ...(json ? { "Content-Type": "application/json" } : {}), ...(s ? { Authorization: `Bearer ${s.token}` } : {}) };
}

export async function api<T = any>(path: string, opts: { method?: string; body?: unknown } = {}): Promise<T> {
  const res = await fetch(API + path, {
    method: opts.method ?? (opts.body !== undefined ? "POST" : "GET"),
    headers: headers(),
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
  });
  if (res.status === 401 && !path.startsWith("/api/auth/")) {
    clearSession();
    if (typeof window !== "undefined") window.location.href = "/login";
  }
  if (!res.ok) throw new ApiError(res.status, await detail(res));
  return res.json();
}

export type StreamEvent = {
  type: string;
  event?: string; // audit feed: original event type (type is "audit")
  payload: any;
  seq?: number;
  ts?: string;
  hash?: string;
  prev?: string;
  actor?: string;
  role?: string;
  run_id?: string;
};

/** fetch()-based SSE reader (EventSource cannot send POST bodies or Authorization headers). */
export async function streamSSE(
  path: string,
  init: { method?: string; body?: unknown },
  onEvent: (e: StreamEvent) => void,
  signal?: AbortSignal,
): Promise<void> {
  const res = await fetch(API + path, {
    method: init.method ?? "POST",
    headers: headers(init.body !== undefined),
    body: init.body !== undefined ? JSON.stringify(init.body) : undefined,
    signal,
  });
  if (res.status === 401) {
    clearSession();
    window.location.href = "/login";
  }
  if (!res.ok || !res.body) throw new ApiError(res.status, await detail(res));
  const reader = res.body.getReader();
  const dec = new TextDecoder();
  let buf = "";
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    buf += dec.decode(value, { stream: true });
    let i: number;
    while ((i = buf.indexOf("\n\n")) >= 0) {
      const block = buf.slice(0, i);
      buf = buf.slice(i + 2);
      const data = block.split("\n").filter((l) => l.startsWith("data:")).map((l) => l.slice(5).trim()).join("");
      if (!data) continue; // heartbeat comments (": ping")
      try {
        onEvent(JSON.parse(data));
      } catch {
        /* ignore malformed frame */
      }
    }
  }
}

export type Approval = {
  id: string;
  run_id: string;
  tool: string;
  args: Record<string, unknown>;
  risk: "low" | "medium" | "high";
  status: "pending" | "approved" | "rejected" | "expired" | "executed";
  reason?: string | null;
  expires_at?: string;
  requester?: string;
  question?: string;
  can_decide?: boolean;
  created_at?: string;
};

export type Tone = "ok" | "info" | "warn" | "danger" | "mute";

/** Turns a raw audit/stream event into one human-readable ledger line. */
export function describe(e: StreamEvent): { label: string; detail: string; tone: Tone } {
  const t = e.event ?? e.type;
  const p = e.payload ?? {};
  const args = (a: unknown) => Object.entries((a as object) ?? {}).map(([k, v]) => `${k}=${typeof v === "string" ? JSON.stringify(v).slice(0, 60) : String(v)}`).join(", ");
  switch (t) {
    case "run.started": return { label: "Run started", detail: p.question ?? "", tone: "mute" };
    case "run.resumed": return { label: "Run resumed", detail: `approval ${p.approval ?? ""} · by ${p.resumed_by ?? ""}`, tone: "info" };
    case "run.paused": return { label: "Paused for human", detail: `${p.tool} · risk ${p.risk}`, tone: "warn" };
    case "run.finished": return { label: "Run finished", detail: p.status ?? "", tone: "ok" };
    case "run.error": return { label: "Run failed", detail: p.error ?? "", tone: "danger" };
    case "guard.input": return { label: "Input guard", detail: `score ${p.score} · ${p.action}${p.labels?.length ? " · " + p.labels.join(", ") : ""}`, tone: p.action === "allow" ? "ok" : p.action === "flag" ? "warn" : "danger" };
    case "guard.blocked": return { label: "Blocked: prompt injection", detail: `strike ${p.strikes}`, tone: "danger" };
    case "guard.indirect_injection": return { label: "Injection stripped from data", detail: `${p.tool} · ${(p.labels ?? []).join(", ")}`, tone: "warn" };
    case "policy.denied": return { label: "RBAC denied", detail: `${p.tool} for role ${p.role}`, tone: "danger" };
    case "agent.route": return { label: p.next === "FINISH" ? "Supervisor: finish" : `Route to ${p.next}`, detail: p.task ?? p.reason ?? "", tone: "info" };
    case "agent.step": return { label: `${p.agent} · step ${p.step}`, detail: (p.tools ?? []).length ? `tools: ${(p.tools as string[]).join(", ")}` : "writing answer", tone: "info" };
    case "llm.call": return { label: "LLM call", detail: `${p.model} · ${p.ms}ms · ${p.tokens_in}→${p.tokens_out} tok`, tone: "mute" };
    case "llm.retry": return { label: "Rate limited", detail: `waiting ${p.wait_s}s (attempt ${p.attempt})`, tone: "warn" };
    case "tool.call": return { label: `Tool: ${p.tool}`, detail: args(p.args), tone: "ok" };
    case "tool.result": return { label: p.ok ? "Tool result" : "Tool refused", detail: `${p.tool} · ${p.ms}ms`, tone: p.ok ? "ok" : "danger" };
    case "approval.required": return { label: "Approval required", detail: `${p.tool}(${args(p.args)}) · risk ${p.risk}`, tone: "warn" };
    case "approval.decided": return { label: `Approval ${p.status}`, detail: p.reason ? `“${p.reason}”` : p.tool, tone: p.status === "approved" ? "ok" : "danger" };
    case "approval.decision_denied": return { label: "Decision refused", detail: p.reason ?? "", tone: "danger" };
    case "approval.not_executed": return { label: "Action not executed", detail: p.status ?? "", tone: "danger" };
    case "mcp.tool.executed": return { label: p.write ? "MCP: write executed" : "MCP: executed", detail: `${p.tool} · ${p.ms}ms`, tone: "ok" };
    case "mcp.tool.failed": return { label: "MCP: failed", detail: `${p.tool} · ${p.error}`, tone: "danger" };
    case "mcp.denied": return { label: "MCP: denied", detail: `${p.tool} · ${p.reason}`, tone: "danger" };
    case "answer.final": return { label: "Answer sealed", detail: `${p.chars} chars`, tone: "ok" };
    case "auth.login": return { label: "Sign-in", detail: p.email ?? "", tone: "mute" };
    case "auth.login_failed": return { label: "Sign-in failed", detail: p.email ?? "", tone: "danger" };
    default: return { label: t, detail: "", tone: "mute" };
  }
}
