"use client";
import { createContext, useContext, useEffect, useState } from "react";
import { Session, clearSession, getSession } from "./api";

type Ctx = { session: Session | null; ready: boolean; logout: () => void };
const AuthCtx = createContext<Ctx>({ session: null, ready: false, logout: () => {} });

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [session, setSession] = useState<Session | null>(null);
  const [ready, setReady] = useState(false);
  useEffect(() => {
    setSession(getSession());
    setReady(true);
  }, []);
  const logout = () => {
    clearSession();
    setSession(null);
    window.location.href = "/login";
  };
  return <AuthCtx.Provider value={{ session, ready, logout }}>{children}</AuthCtx.Provider>;
}

export const useAuth = () => useContext(AuthCtx);
