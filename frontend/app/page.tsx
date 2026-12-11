"use client";
import { useEffect } from "react";
import { getSession } from "@/lib/api";

export default function Home() {
  useEffect(() => {
    window.location.replace(getSession() ? "/copilot" : "/login");
  }, []);
  return null;
}
