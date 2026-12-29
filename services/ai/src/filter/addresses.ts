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

/** Groups that every Windows has, by their SID, and that every domain has, by the last number of theirs. */
const GROUPS: Readonly<Record<string, string>> = {
  "S-1-1-0": "everyone",
  "S-1-5-7": "anonymous",
  "S-1-5-11": "authenticated-users",
  "S-1-5-32-544": "administrators",
  "S-1-5-32-545": "users",
  "S-1-5-32-546": "guests",
  "S-1-5-32-547": "power-users",
  "S-1-5-32-548": "account-operators",
  "S-1-5-32-549": "server-operators",
  "S-1-5-32-550": "print-operators",
  "S-1-5-32-551": "backup-operators",
  "S-1-5-32-555": "remote-desktop-users",
  "S-1-5-32-578": "hyper-v-administrators",
  "S-1-5-32-580": "remote-management-users",
  512: "domain-admins",
  513: "domain-users",
  514: "domain-guests",
  515: "domain-computers",
  516: "domain-controllers",
  518: "schema-admins",
  519: "enterprise-admins",
  520: "group-policy-owners",
  526: "key-admins",
  527: "enterprise-key-admins",
};
/** The rest of those that every Windows has. Windows gives an account the numbers 500 to 504, and no group. */
const SHARED =
  /^S-1-(?:2-[01]|3-[0-4]|5-(?:[1-4]|[89]|1[0-5]|113|114|32-\d+|64-\d+)|15-2-[12]|16-\d+|18-\d+)$/;

/** A SID as Windows writes it: zeros before a number count for nothing. */
const plain = (sid: string): string => sid.toUpperCase().replace(/-0+(?=\d)/g, "-");

/**
 * The name of a group that every Windows or every domain has alike, `other-group` when it has none here, or
 * null: a SID that is a person's, a computer's or a group's that somebody made.
 */
export function groupOf(sid: string): string | null {
  const s = plain(sid);
  const ofDomain = /^S-1-5-21-\d+-\d+-\d+-(\d{1,3})$/.exec(s)?.[1];
  if (ofDomain !== undefined)
    return /^50[0-4]$/.test(ofDomain) ? null : (GROUPS[ofDomain] ?? "other-group");
  return GROUPS[s] ?? (SHARED.test(s) ? "other-group" : null);
}

/** The kind of a SID; a machine's own accounts are told from a domain's by the event's names. */
export function sidKind(sid: string, own: OwnNames): string {
  const s = plain(sid);
  const group = groupOf(s);
  if (group !== null) return group;
  if (s === "S-1-5-18") return "local-system";
  if (/^S-1-5-(?:19|20|6|17)$/.test(s) || /^S-1-5-(?:80|82|83|90|96|113)-/.test(s))
    return "service";
  if (/^S-1-12-1-/.test(s)) return "domain-user";
  if (/^S-1-5-21-\d+-\d+-\d+-50[0-4]$/.test(s)) return "built-in-account";
  if (/^S-1-5-21-/.test(s)) {
    if (own.domain === null || own.computer === null) return "account";
    return own.domain === own.computer ? "local-user" : "domain-user";
  }
  return "other";
}
