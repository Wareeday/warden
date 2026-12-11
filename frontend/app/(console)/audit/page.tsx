"use client";
import { useEffect, useRef, useState } from "react";
import { StreamEvent, api, describe, streamSSE } from "@/lib/api";
import { useAuth } from "@/lib/auth";

type Row = StreamEvent & { fresh?: boolean };
const time = (iso?: string) => (iso ? new Date(iso).toLocaleTimeString([], { hour12: false }) : "");

export default function Audit() {
  const { session } = useAuth();
  const [rows, setRows] = useState<Row[]>([]);
  const [live, setLive] = useState(true);
  const [filter, setFilter] = useState("");
  const [verified, setVerified] = useState<Record<string, string>>({});
  const abort = useRef<AbortController | null>(null);

  useEffect(() => {
    if (!session?.permissions.includes("audit:read")) return;
    api<{ events: StreamEvent[] }>("/api/audit/recent").then((r) => setRows(r.events.slice().reverse())).catch(() => {});
  }, [session]);

  useEffect(() => {
    if (!live || !session?.permissions.includes("audit:read")) return;
    const ctl = new AbortController();
    abort.current = ctl;
    streamSSE("/api/audit/stream", { method: "GET" }, (ev) => {
      setRows((r) => [{ ...ev, type: ev.event ?? ev.type, fresh: true }, ...r].slice(0, 300));
    }, ctl.signal).catch(() => {});
    return () => ctl.abort();
  }, [live, session]);

  async function verify(runId: string) {
    const v = await api<{ ok: boolean; events: number; broken_at_seq?: number }>(`/api/audit/verify/${runId}`);
    setVerified((x) => ({ ...x, [runId]: v.ok ? `intact · ${v.events} events` : `BROKEN at #${v.broken_at_seq}` }));
  }

  if (!session?.permissions.includes("audit:read")) return <p className="sub">The audit trail requires the audit:read permission (admin).</p>;
  const shown = rows.filter((r) => !filter || JSON.stringify(r).toLowerCase().includes(filter.toLowerCase()));
  return (
    <>
      <h1>Audit trail</h1>
      <p className="sub">Append-only and hash-chained per run. The database refuses UPDATE, DELETE and TRUNCATE on this table; “verify” recomputes every hash.</p>
      <div className="toolbar">
        <span className={`live ${live ? "" : "off"}`}>{live ? "LIVE" : "PAUSED"}</span>
        <button className="btn sm" onClick={() => setLive((l) => !l)}>{live ? "Pause" : "Resume"}</button>
        <input className="field" style={{ maxWidth: 300 }} placeholder="Filter (type, tool, user, run…)" value={filter} onChange={(e) => setFilter(e.target.value)} />
      </div>
      <div className="panel" style={{ overflow: "auto" }}>
        <table className="audit-table">
          <thead><tr><th>Time</th><th>Run</th><th>Actor</th><th>Event</th><th>Detail</th><th>Hash</th></tr></thead>
          <tbody>
            {shown.map((r, i) => {
              const d = describe(r);
              return (
                <tr key={`${r.run_id}-${r.seq}-${i}`} className={r.fresh ? "fresh" : ""}>
                  <td className="mono">{time(r.ts)}</td>
                  <td>
                    {r.run_id && r.run_id !== "system" ? (
                      <span className="link mono" onClick={() => verify(r.run_id!)} title="verify this run's hash chain">{r.run_id.slice(0, 8)}</span>
                    ) : <span className="mono">system</span>}
                    {r.run_id && verified[r.run_id] && <div className="mono" style={{ color: verified[r.run_id].startsWith("BROKEN") ? "var(--red)" : "var(--pine)" }}>{verified[r.run_id]}</div>}
                  </td>
                  <td>{r.actor ?? "—"}</td>
                  <td><span className={`tone ${d.tone}`} />{d.label}</td>
                  <td style={{ color: "var(--ink-3)", maxWidth: 380, wordBreak: "break-word" }}>{d.detail}</td>
                  <td className="mono">{r.hash}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {!shown.length && <div className="empty" style={{ padding: 24 }}>No events yet.</div>}
      </div>
    </>
  );
}
