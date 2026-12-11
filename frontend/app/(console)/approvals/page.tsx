"use client";
import { useCallback, useEffect, useState } from "react";
import { ArgList } from "@/components/ApprovalCard";
import { Approval, api } from "@/lib/api";
import { useAuth } from "@/lib/auth";

const ago = (iso?: string) => {
  if (!iso) return "";
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  return s < 60 ? `${Math.floor(s)}s ago` : s < 3600 ? `${Math.floor(s / 60)}m ago` : `${Math.floor(s / 3600)}h ago`;
};

export default function Approvals() {
  const { session } = useAuth();
  const canDecide = !!session?.permissions.includes("approvals:decide");
  const [inbox, setInbox] = useState<Approval[]>([]);
  const [mine, setMine] = useState<Approval[]>([]);
  const [reason, setReason] = useState<Record<string, string>>({});
  const [msg, setMsg] = useState<Record<string, string>>({});

  const load = useCallback(async () => {
    if (canDecide) setInbox((await api<{ items: Approval[] }>("/api/approvals/inbox")).items);
    setMine((await api<{ items: Approval[] }>("/api/approvals/mine")).items);
  }, [canDecide]);

  useEffect(() => {
    load().catch(() => {});
    const id = setInterval(() => load().catch(() => {}), 4000);
    return () => clearInterval(id);
  }, [load]);

  async function decide(a: Approval, approve: boolean) {
    try {
      await api(`/api/approvals/${a.id}/decide`, { body: { approve, reason: reason[a.id] || undefined } });
      await load();
    } catch (e: any) {
      setMsg((m) => ({ ...m, [a.id]: e.message }));
    }
  }

  return (
    <>
      <h1>Approvals</h1>
      <p className="sub">Every write an agent proposes stops here. Approve only the exact arguments you see: they are cryptographically bound to the execution.</p>

      {canDecide && (
        <>
          <h3>Waiting for you</h3>
          <div className="cards">
            {!inbox.length && <div className="panel acard" style={{ color: "var(--ink-3)" }}>Nothing pending. Ask the copilot (as a sales rep) to “Move deal 2 to negotiation” to create one.</div>}
            {inbox.map((a) => (
              <div key={a.id} className="panel acard">
                <div className="top">
                  <b className="mono" style={{ fontSize: 14 }}>{a.tool}</b>
                  <span className={`badge ${a.risk}`}>{a.risk} risk</span>
                  <span className="who2">requested by {a.requester} · {ago(a.created_at)}</span>
                </div>
                <div className="d" style={{ color: "var(--ink-2)" }}>“{a.question}”</div>
                <ArgList args={a.args} />
                <div className="row-actions">
                  <input className="field" style={{ maxWidth: 280 }} placeholder="Reason (optional)" value={reason[a.id] ?? ""} onChange={(e) => setReason((r) => ({ ...r, [a.id]: e.target.value }))} />
                  <button className="btn primary" disabled={!a.can_decide} onClick={() => decide(a, true)}>Approve</button>
                  <button className="btn danger" disabled={!a.can_decide} onClick={() => decide(a, false)}>Reject</button>
                  {!a.can_decide && <span className="err">You cannot decide your own {a.risk === "high" ? "high-risk " : ""}request.</span>}
                  {msg[a.id] && <span className="err">{msg[a.id]}</span>}
                </div>
              </div>
            ))}
          </div>
        </>
      )}

      <h3 style={{ marginTop: 28 }}>My requests</h3>
      <div className="cards">
        {!mine.length && <div className="panel acard" style={{ color: "var(--ink-3)" }}>You have not requested any changes yet.</div>}
        {mine.map((a) => (
          <div key={a.id} className="panel acard">
            <div className="top">
              <b className="mono" style={{ fontSize: 14 }}>{a.tool}</b>
              <span className={`badge ${a.risk}`}>{a.risk} risk</span>
              <span className="badge">{a.status}</span>
              <span className="who2">{ago(a.created_at)}</span>
            </div>
            <ArgList args={a.args} />
            {a.reason && <div className="d">Reason: “{a.reason}”</div>}
          </div>
        ))}
      </div>
    </>
  );
}
