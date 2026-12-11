"use client";
import { FormEvent, useState } from "react";
import { api, setSession, Session } from "@/lib/api";

const DEMO = process.env.NEXT_PUBLIC_DEMO_ACCOUNTS === "true";
const ACCOUNTS = [
  ["viewer", "sees products only"],
  ["analyst", "read-only, PII masked"],
  ["sales", "can propose CRM changes"],
  ["manager", "approves changes"],
  ["admin", "audit + everything"],
];

export default function Login() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(e?: FormEvent, creds?: { email: string; password: string }) {
    e?.preventDefault();
    setBusy(true);
    setError("");
    try {
      const body = creds ?? { email, password };
      const r = await api<{ access_token: string; user: Session["user"]; permissions: string[] }>("/api/auth/login", { body });
      setSession({ token: r.access_token, user: r.user, permissions: r.permissions });
      window.location.href = "/copilot";
    } catch (err: any) {
      setError(err.message ?? "Sign-in failed");
      setBusy(false);
    }
  }

  return (
    <main className="login">
      <section className="hero">
        <div className="brand"><i /> Warden <small>MCP copilot</small></div>
        <div>
          <h2>Agents that act, with a paper trail.</h2>
          <p>Ask in plain language. Specialist agents query SQL, CRM and ERP through MCP, every change waits for a human, and every step is sealed in a hash-chained ledger.</p>
          <div className="ledger-art" aria-hidden>
            <div><b>guard.input</b> score 0.00 · allow <s>a31f9c</s></div>
            <div><b>agent.route</b> crm_agent <s>5be0d2</s></div>
            <div><b>tool.call</b> crm_get_customer(id=3) <s>c9a7e1</s></div>
            <div className="warn"><b>guard.indirect</b> injection stripped <s>0d44ba</s></div>
            <div className="warn"><b>approval</b> required · risk medium <s>f1c8a0</s></div>
            <div className="bad"><b>rbac.denied</b> erp_create_po · analyst <s>7e29bd</s></div>
          </div>
        </div>
        <span className="mono" style={{ opacity: 0.6 }}>RBAC · HITL · SQL guard · SSE audit</span>
      </section>
      <section className="form">
        <form onSubmit={submit}>
          <h1>Sign in</h1>
          <label>Email<input className="field" type="email" autoComplete="username" value={email} onChange={(e) => setEmail(e.target.value)} required /></label>
          <label>Password<input className="field" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required /></label>
          {error && <div className="err" role="alert">{error}</div>}
          <button className="btn primary" disabled={busy}>{busy ? "Signing in…" : "Sign in"}</button>
          {DEMO && (
            <div className="demo">
              <p>Demo accounts (password <span className="mono">demo1234</span>)</p>
              <div className="chips">
                {ACCOUNTS.map(([name, hint]) => (
                  <button type="button" key={name} className="ex" title={hint} onClick={() => submit(undefined, { email: `${name}@acme.test`, password: "demo1234" })}>
                    {name}
                  </button>
                ))}
              </div>
            </div>
          )}
        </form>
      </section>
    </main>
  );
}
