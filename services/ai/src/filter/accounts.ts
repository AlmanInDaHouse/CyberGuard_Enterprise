/** An account, after a switch that takes one. */
import { isIP } from "node:net";
import { host } from "./hosts.js";
import type { Line } from "./line.js";
import { MARK } from "./values.js";
import { T, find, isProgram } from "./words.js";

/**
 * The account at `i`; returns its end, or 0 when it is read as the rest is. After a program that takes
 * none there (`known` false), only a password after the name is told: what the name is, the reader says.
 */
export function account(r: Line, i: number, known: boolean): number {
  const { s } = r;
  // Windows' own account is nobody's name.
  const system = /^(?:nt authority\\)?(?:system|localsystem)(?![\w\\@.-])/i.exec(
    s.slice(i, i + 40),
  );
  if (system !== null) {
    r.hole((e) => e.numbered("sid", "S-1-5-18", " local-system"), i, i + system[0].length);
    return i + system[0].length;
  }
  const m =
    /^(?:([^\s"'\\/:@<>,;|&()=]{1,64})\\)?([^\s"'\\/:@<>,;|&()=]{1,64})(?:@([A-Za-z0-9.-]{1,128}))?/.exec(
      s.slice(i, i + 260),
    );
  if (m === null) return 0;
  const [all, where, name = "", mail] = m;
  if (/^[-/%$*]/.test(all) || /^\d+$/.test(name)) return 0;
  if (
    where === undefined &&
    mail === undefined &&
    find("extension", /\.[^.]+$/.exec(name)?.[0] ?? "") !== undefined
  )
    return 0;
  let p = i + all.length;
  if (/[\\/]/.test(s[p] ?? "") || /^:[\\/]/.test(s.slice(p, p + 2))) return 0;
  let end = p + 1;
  if (s[p] === ":") while (end < s.length && !/[\s"'&|;<>]/.test(s[end] as string)) end += 1;
  const secret = s[p] === ":" && end > p + 1 ? { v: p + 1, end } : null;
  const mine = r.isOwn(name) === "user";
  // An address and its port are no name and its password.
  if (
    !known &&
    secret !== null &&
    (isIP(name) !== 0 || T.tld.has(`.${name.split(".").slice(1).at(-1)?.toLowerCase()}`))
  )
    return 0;
  r.named = true;
  if (!known || (!mine && secret === null && isProgram(name))) {
    if (secret !== null) r.tell(secret.v, secret.end, MARK);
    return 0;
  }
  p = i;
  if (where !== undefined) {
    const whose = r.isOwn(where);
    if (where === ".") r.sign(p);
    else if (whose === "host") r.who((e) => e.numbered("host", where), p, p + where.length);
    else if (whose === "domain") r.who(() => "<name>", p, p + where.length);
    else r.hole(() => "<name>", p, p + where.length);
    p += where.length;
    r.separator(p);
    p += 1;
  }
  person(r, name, p, p + name.length);
  p += name.length;
  if (mail !== undefined) {
    r.mark("@", p, p + 1);
    host(r, mail, p + 1, p + 1 + mail.length);
    p += 1 + mail.length;
  }
  if (secret !== null) r.tell(secret.v, secret.end, MARK);
  return p;
}

/** Somebody's name, where nothing but a name stands. Another's than the event's own is another act. */
export function person(r: Line, name: string, a: number, b: number): void {
  if (r.isOwn(name) === "user") r.who((e) => e.numbered("user", name), a, b);
  else r.hole((e) => e.numbered("user", name), a, b);
}
