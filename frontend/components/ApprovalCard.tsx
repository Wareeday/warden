"use client";
import { Approval } from "@/lib/api";

export function ArgList({ args }: { args: Record<string, unknown> }) {
  return (
    <dl className="kv">
      {Object.entries(args).map(([k, v]) => (<div key={k} style={{ display: "contents" }}><dt>{k}</dt><dd>{String(v)}</dd></div>))}
    </dl>
  );
}

/** Requester-side card: shows what is waiting for a human and what was decided. */
export default function ApprovalCard({ a }: { a: Approval }) {
  const cls = a.status === "approved" || a.status === "executed" ? "done" : a.status === "rejected" || a.status === "expired" ? "bad" : "";
  return (
    <div className={`approval ${cls}`}>
      <h4>
        {a.status === "pending" ? "Waiting for human approval" : `Approval ${a.status}`}
        <span className={`badge ${a.risk}`}>{a.risk} risk</span>
      </h4>
      <div className="mono" style={{ fontSize: 12 }}>{a.tool}</div>
      <ArgList args={a.args} />
      {a.status === "pending" && <div className="wait"><span className="dots"><i /><i /><i /></span> A manager must approve before anything is written. Nothing has changed yet.</div>}
      {a.reason && <div className="d" style={{ color: "var(--ink-3)", fontSize: 13 }}>Reason: “{a.reason}”</div>}
    </div>
  );
}
