"use client";
import { useEffect, useRef } from "react";
import { StreamEvent, describe } from "@/lib/api";

export type Verify = { ok: boolean; events: number; head?: string; broken_at_seq?: number } | null;

export default function Trace({ events, verify, busy }: { events: StreamEvent[]; verify?: Verify; busy?: boolean }) {
  const end = useRef<HTMLDivElement>(null);
  useEffect(() => { end.current?.scrollIntoView({ block: "nearest" }); }, [events.length]);
  const rows = events.filter((e) => e.type !== "token" && e.type !== "done");
  if (!rows.length) return <div className="empty" style={{ padding: "28px 0" }}>The agent trace appears here: guard checks, routing, tool calls, approvals. Each line is sealed with a hash.</div>;
  return (
    <>
      <div className="rail">
        {rows.map((e, i) => {
          const d = describe(e);
          return (
            <div key={`${e.seq ?? "x"}-${i}`} className={`ev ${d.tone}`}>
              <span className="node" />
              <div className="l">{d.label}{e.hash && <span className="hash mono" title={`sha256 chain: ${e.prev ?? "genesis"} → ${e.hash}`}>{e.hash.slice(0, 6)}</span>}</div>
              {d.detail && <div className="d">{d.detail}</div>}
            </div>
          );
        })}
        {busy && <div className="ev mute"><span className="node" /><div className="l dots"><i /><i /><i /></div></div>}
      </div>
      {verify && (
        <div className={`seal ${verify.ok ? "ok" : "bad"}`}>
          {verify.ok ? `Chain intact · ${verify.events} events · head ${verify.head}` : `Chain BROKEN at event ${verify.broken_at_seq}`}
        </div>
      )}
      <div ref={end} />
    </>
  );
}
