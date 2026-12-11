"use client";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import { useAuth } from "@/lib/auth";

export default function ConsoleLayout({ children }: { children: React.ReactNode }) {
  const { session, ready, logout } = useAuth();
  const path = usePathname();
  const [pending, setPending] = useState(0);
  const canApprove = !!session?.permissions.includes("approvals:decide");
  const canAudit = !!session?.permissions.includes("audit:read");

  useEffect(() => {
    if (ready && !session) window.location.replace("/login");
  }, [ready, session]);

  useEffect(() => {
    if (!canApprove) return;
    let live = true;
    const tick = () => api<{ items: { can_decide: boolean }[] }>("/api/approvals/inbox").then((r) => live && setPending(r.items.filter((i) => i.can_decide).length)).catch(() => {});
    tick();
    const id = setInterval(tick, 5000);
    return () => { live = false; clearInterval(id); };
  }, [canApprove]);

  if (!ready || !session) return null;
  const link = (href: string, label: string, extra?: React.ReactNode) => (
    <Link href={href} className={path.startsWith(href) ? "on" : ""}>{label}{extra}</Link>
  );
  return (
    <>
      <header className="topbar">
        <div className="brand"><i /> Warden <small>MCP copilot</small></div>
        <nav className="nav">
          {link("/copilot", "Copilot")}
          {link("/approvals", "Approvals", pending > 0 && <span className="count">{pending}</span>)}
          {canAudit && link("/audit", "Audit")}
        </nav>
        <div className="spacer" />
        <div className="who">
          <span className="email">{session.user.email}</span>
          <span className="badge role">{session.user.role.replace("_", " ")}</span>
          <button className="btn sm" onClick={logout}>Sign out</button>
        </div>
      </header>
      <main className="page">{children}</main>
    </>
  );
}
