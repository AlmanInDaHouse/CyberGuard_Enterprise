/** What stands for a computer: a name, an address, a domain, a URL. And a SID and a hash. */
import { isIP } from "node:net";
import { addressKind, groupOf, isSid, sidKind, urlHost } from "./addresses.js";
import { bucket } from "./characters.js";
import { looksLike } from "./likeness.js";
import type { Line } from "./line.js";
import { ownQuote } from "./quotes.js";
import type { EventState } from "./state.js";
import { T, find, lower, programFile } from "./words.js";

/** A computer, by its name or its address. Another's name than the event's own is kept in the act. */
export function host(r: Line, text: string, a: number, b: number): void {
  if (text === "") return;
  const kind = r.isOwn(text);
  if (kind === "host" || kind === "user") {
    r.who((e) => e.numbered(kind, text), a, b);
    return;
  }
  if (address(r, text, a, b)) return;
  if (/^localhost$/i.test(text)) {
    r.word("localhost", a, b, "bare");
    return;
  }
  if (text.includes(".") && domain(r, text, a, b)) return;
  r.hole((e) => e.numbered("host", text), a, b);
}

/** An address, in any form that a program reads as one. */
export function address(r: Line, text: string, a: number, b: number): boolean {
  let ip = text;
  if (isIP(ip) === 0) {
    if (!/^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}$/i.test(text)) return false;
    const read = urlHost(text);
    if (read === null || isIP(read) === 0) return false;
    ip = read;
  }
  const kind = addressKind(ip);
  r.who((e) => e.numbered("address", ip, ` ${kind}`), a, b);
  return true;
}

export function domain(r: Line, text: string, a: number, b: number): boolean {
  if (text.length > 253) return false;
  const listable = lower(text.replace(/\.$/, ""));
  const plain = listable ?? text.toLowerCase();
  if (
    !/^(?:[\p{L}\p{N}_](?:[\p{L}\p{N}_-]{0,61}[\p{L}\p{N}_])?\.)+[\p{L}\p{N}-]{2,63}$/u.test(
      plain,
    ) ||
    /^[\d.]+$/.test(plain)
  )
    return false;
  const labels = plain.split(".");
  // A label that is a name of the event's own, but for what every domain ends in: the list's word would say
  // it, so what is listed is looked for after it.
  const own = labels.slice(0, -1).findLastIndex((x) => r.isOwn(x) !== null);
  const mine = [...r.e.own.domains].some((d) => plain === d || plain.endsWith(`.${d}`));
  if (listable !== null && !mine) {
    for (let k = own + 1; k < labels.length - 1; k += 1) {
      const listed = T.domain.get(labels.slice(k).join("."));
      if (listed === undefined) continue;
      const from = a + labels.slice(0, k).join(".").length;
      if (k > 0) {
        r.hole(() => "<name>", a, from);
        r.mark(".", from, from + 1);
      }
      r.word(listed, k > 0 ? from + 1 : a, b, "domain");
      return true;
    }
  }
  if (/(?:^|\.)xn--/.test(plain)) r.e.flags.add("non_latin");
  const tld = T.tld.get(`.${labels.at(-1)}`) ?? "other";
  // Beside a name of the event's own, what another label looks like would be said of the client.
  const like = mine || own >= 0 ? null : looksLike(r.e.without(plain), r.e.own.brands);
  const made = `<domain tld=${tld} length=${bucket(plain.length)} digits=${/\d/.test(plain) ? "yes" : "no"}${like === null ? "" : ` looks-like=${like}`}>`;
  r.hole(() => made, a, b);
  return true;
}

/** A SID. Which one it is stays out of the act, but for a group that names nobody: that one is kept as typed. */
export function sidAt(r: Line, text: string, a: number, b: number): boolean {
  if (!isSid(text)) return false;
  const kind = sidKind(text, r.e.own);
  const made = (e: EventState): string => e.numbered("sid", text, ` ${kind}`);
  if (groupOf(text) === null) r.who(made, a, b);
  else r.hole(made, a, b);
  return true;
}

export function hashAt(r: Line, text: string, a: number, b: number): boolean {
  if (!/^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{96}|[0-9a-f]{128})$/i.test(text))
    return false;
  r.hole(() => `<hash length=${text.length}>`, a, b);
  return true;
}

/**
 * What of an address, `text` from `p` on, stands before the `&` that ends it: a shell runs what comes after one. It
 * goes on in quotes of its own and, where no shell is told, before the name of a query's next part, `&name=`, unless
 * that is a program or a word of cmd's.
 */
function upToAnd(r: Line, text: string, p: number, isHeld: boolean): string {
  if (isHeld) return text;
  for (const { index } of text.matchAll(/&/g)) {
    if (!r.ends.isOperator(p + index)) continue;
    if (r.isCmd || r.isPowerShell || r.isBash) return text.slice(0, index);
    const name = /^&(?:amp;)?([\w.[\]%-]{1,64})=/.exec(text.slice(index, index + 72))?.[1];
    const l = lower(name ?? "");
    if (name === undefined || l === null || T.command.has(l) || programFile(name) !== undefined)
      return text.slice(0, index);
  }
  return text;
}

/** A URL at `i`: its scheme, its host, a port, and that there is a user, a path or a query. */
export function url(r: Line, i: number): number {
  const { s } = r;
  const at = (re: RegExp, p: number): RegExpExecArray | null => {
    re.lastIndex = p;
    return re.exec(s);
  };
  const m = at(/([A-Za-z][A-Za-z0-9+.-]{0,20}):\/\//y, i);
  if (m === null) return 0;
  const isHeld = ownQuote(r, i) !== "";
  const typed = m[1] as string;
  const scheme = find("scheme", typed);
  if (scheme === undefined) r.unknown(i, i + typed.length);
  else r.word(scheme, i, i + typed.length, "scheme");
  let p = i + typed.length;
  r.sign(p, p + 3);
  p += 3;
  const part = (re: RegExp): string => upToAnd(r, at(re, p)?.[0] ?? "", p, isHeld);
  let authority = part(/(?:<redacted>|[^/?#\s"'<>|;,)\\])*/y);
  const user = authority.lastIndexOf("@");
  if (user >= 0) {
    r.hole(() => "<userinfo>", p, p + user);
    r.mark("@", p + user, p + user + 1);
    p += user + 1;
    authority = authority.slice(user + 1);
  }
  const v6 = /^\[([^\]]*)\]/.exec(authority);
  const name = v6 !== null ? (v6[1] as string) : (authority.split(":", 1)[0] as string);
  if (v6 !== null) {
    r.sign(p);
    if (!address(r, name, p + 1, p + 1 + name.length) && name !== "")
      r.unknown(p + 1, p + 1 + name.length);
    r.sign(p + 1 + name.length);
    p += v6[0].length;
  } else {
    host(r, name, p, p + name.length);
    p += name.length;
  }
  const after = authority.slice(v6 !== null ? v6[0].length : name.length);
  if (after.startsWith(":")) {
    r.sign(p);
    const port = after.slice(1);
    // An `@` further on: what reads as a port may be the start of a password.
    const mail = /^[^\s"'<>]*@/.test(s.slice(p + after.length, p + after.length + 2048));
    if (!mail && (T.number.has(port) || /^\d{1,3}$/.test(port)))
      r.number(port, p + 1, p + 1 + port.length, { known: true });
    else if (port !== "") r.hole(() => "<port>", p + 1, p + 1 + port.length);
    p += after.length;
  } else if (after !== "") {
    r.unknown(p, p + after.length);
    p += after.length;
  }
  // What a shell puts into the address, `$(...)`, is read by itself.
  const way = part(/(?:<redacted>|\$(?!\()|[^$?#\s"'<>|;,)\\])*/y);
  if (way.startsWith("/")) {
    r.sign(p);
    if (way.length > 1) {
      const ending = /(\.[A-Za-z0-9-]{1,16})$/.exec(way)?.[1];
      const listed = ending === undefined ? undefined : find("extension", ending);
      r.hole(
        () => (listed === undefined ? "<path>" : `<path extension=${listed}>`),
        p + 1,
        p + way.length,
      );
    }
    p += way.length;
  }
  if (s[p] === "?" || s[p] === "#") {
    const query = part(/(?:<redacted>|\$(?!\()|[^$\s"'<>|;)\\])*/y);
    r.sign(p);
    if (query.length > 1) r.hole(() => "<query>", p + 1, p + query.length);
    p += query.length;
  }
  return p;
}
