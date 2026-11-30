"use client";

import { useRouter } from "next/navigation";
import { useEffect } from "react";

/** The lists' refresh, a constant of the code (SPEC-026 §Operational §10). */
export const REFRESH_INTERVAL_MS = 30_000;

/** A list page's refresh while it is open (SPEC-026 §Operational §9, phase 2): every 30 seconds
 *  the router reads the page again on the server, by the same reads, with no WebSocket
 *  (SPEC-009 §Out of scope). It renders nothing. */
export function AutoRefresh() {
  const router = useRouter();
  useEffect(() => {
    const timer = setInterval(() => router.refresh(), REFRESH_INTERVAL_MS);
    return () => clearInterval(timer);
  }, [router]);
  return null;
}
