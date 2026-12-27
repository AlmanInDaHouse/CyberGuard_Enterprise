/** The kind of an address and of a SID (SPEC-038 §Data contracts §3). */
import { isIP } from "node:net";
import type { OwnNames } from "./own-names.js";

/** What `URL` reads of a host, or `null` when it reads none. */
export function urlHost(host: string): string | null {
  try {
    return new URL(`http://${host}/`).hostname;
  } catch {
    return null;
  }
}

function v4Kind(x: number, y: number): string {
  if (x === 127) return "loopback";
  if (
    x === 10 ||
    (x === 172 && y >= 16 && y <= 31) ||
    (x === 192 && y === 168) ||
    (x === 100 && y >= 64 && y <= 127)
  )
    return "private";
  if (x === 169 && y === 254) return "link-local";
  if (x >= 224 && x <= 239) return "multicast";
  if (x === 0 || x >= 240) return "unspecified";
  return "public";
}

/** The kind of a text that `isIP` takes. */
export function addressKind(text: string): string {
  if (isIP(text) === 4) {
    const [x = 0, y = 0] = text.split(".").map(Number);
    return v4Kind(x, y);
  }
  const canonical = urlHost(`[${text}]`)?.slice(1, -1);
  if (canonical === undefined) return "unspecified";
  const [head = "", tail] = canonical.split("::");
  const a = head === "" ? [] : head.split(":");
  const b = tail === undefined || tail === "" ? [] : tail.split(":");
  const zeros = new Array<string>(Math.max(0, 8 - a.length - b.length)).fill("0");
  const g = [...a, ...zeros, ...b].map((x) => Number.parseInt(x, 16));
  const at = (i: number): number => g[i] ?? 0;
  if (g.slice(0, 5).every((x) => x === 0) && at(5) === 0xffff)
    return v4Kind(at(6) >> 8, at(6) & 255);
  if (g.every((x) => x === 0)) return "unspecified";
  if (g.slice(0, 7).every((x) => x === 0) && at(7) === 1) return "loopback";
  if ((at(0) & 0xfe00) === 0xfc00) return "private";
  if ((at(0) & 0xffc0) === 0xfe80) return "link-local";
  if ((at(0) & 0xff00) === 0xff00) return "multicast";
  return "public";
}

export const isSid = (text: string): boolean => /^S-1-\d+(?:-\d+)+$/i.test(text);

/** The kind of a SID; a machine's own accounts are told from a domain's by the event's names. */
export function sidKind(sid: string, own: OwnNames): string {
  const s = sid.toUpperCase();
  if (s === "S-1-5-18") return "local-system";
  if (/^S-1-5-(?:19|20|6|17)$/.test(s) || /^S-1-5-(?:80|82|83|90|96|113)-/.test(s))
    return "service";
  if (/^S-1-5-32-/.test(s)) return "built-in-group";
  if (/^S-1-12-1-/.test(s)) return "domain-user";
  if (/^S-1-5-21-\d+-\d+-\d+-50[0-4]$/.test(s)) return "built-in-account";
  if (/^S-1-5-21-/.test(s)) {
    if (own.domain === null || own.computer === null) return "account";
    return own.domain === own.computer ? "local-user" : "domain-user";
  }
  return "other";
}
