/** An account, after a switch that takes one. */
import { isIP } from "node:net";
import { host } from "./hosts.js";
import type { Line } from "./line.js";
import { quoteAt } from "./quotes.js";
import { bareEnd, ownQuotedEnd } from "./values.js";
import { T, find, isProgram } from "./words.js";

/**
 * Where the colon stands that parts an account from its password, in the argument that begins at `i`; or -1. In
 * quotes the argument goes to their end, whatever it holds. The colon of an address, of a drive's path and of a
 * variable's name parts nothing.
 */
function colonAt(r: Line, i: number, known: boolean): number {
  const { s } = r;
  const holder = quoteAt(r, i - 1);
  const end =
    holder === null ? bareEnd(r, i, [], /[\s&|;<>]/) : ownQuotedEnd(r, i, holder, [], i - 1);
  const text = s.slice(i, end);
  const variable = /^(?:%[^%\s]*%|\$(?:\{[^}\s]*\}|\w+:\w+))/.exec(text)?.[0].length ?? 0;
  const colon = text.indexOf(":", variable);
  if (colon < 0) return -1;
  const [name, rest] = [text.slice(0, colon), text.slice(colon + 1)];
  if (rest.startsWith("//") || (name.length === 1 && /^[\\/]/.test(rest))) return -1;
  if (holder === null && rest === "") return -1;
  // In a program nobody knows, an address and its port are no name and its password, nor is a digit's.
  const isHost =
    isIP(name) !== 0 || T.tld.has(`.${name.split(".").slice(1).at(-1)?.toLowerCase()}`);
  if (!known && (isHost || /^(?:\d+|[-/].*)$/.test(name))) return -1;
  return i + colon;
}

/**
 * The account at `i`; returns its end, or 0 when it is read as the rest is. After a program that takes
 * none there (`known` false), only a password after the name is told: what the name is, the reader says.
 * What stands after the name's colon is a password, up to the quote that holds the two.
 */
export function account(r: Line, i: number, known: boolean): number {
  const { s } = r;
  // Windows' own account is nobody's name.
  const system = /^(?:nt authority\\)?(?:system|localsystem)(?![\w\\@.:-])/i.exec(
    s.slice(i, i + 40),
  );
  if (system !== null) {
    r.hole((e) => e.numbered("sid", "S-1-5-18", " local-system"), i, i + system[0].length);
    return i + system[0].length;
  }
  const colon = colonAt(r, i, known);
  if (colon >= 0) {
    r.command.say("account");
    r.secretFrom(colon + 1, quoteAt(r, i - 1), i - 1);
    // A name of several words, or with a sign in it.
    if (known && /[\s&|;,()=<>]/.test(s.slice(i, colon)) && !/[\\/<>]/.test(s.slice(i, colon))) {
      person(r, s.slice(i, colon), i, colon);
      return colon;
    }
  }
  const m =
    /^(?:([^\s"'\\/:@<>,;|&()=]{1,64})\\)?([^\s"'\\/:@<>,;|&()=]{1,64})(?:@([A-Za-z0-9.-]{1,128}))?/.exec(
      s.slice(i, i + 260),
    );
  if (m === null) return 0;
  const [all, where, name = "", mail] = m;
  let p = i + all.length;
  const hasSecret = colon === p;
  // `-u 1000:1000`: digits are a name when a colon says that a password follows.
  if (/^[-/%$*]/.test(all) || (/^\d+$/.test(name) && !(known && hasSecret))) return 0;
  if (
    where === undefined &&
    mail === undefined &&
    find("extension", /\.[^.]+$/.exec(name)?.[0] ?? "") !== undefined
  )
    return 0;
  // A path or an address, and not a name.
  if (
    /^(?:\/|\\(?!\\{0,6}["']))/.test(s.slice(p, p + 9)) ||
    (s[p] === ":" && !hasSecret && !/^:?(?:$|[\s"'&|;<>])/.test(s.slice(p, p + 2)))
  )
    return 0;
  const mine = r.isOwn(name) === "user";
  r.command.say("account");
  if (!known || (!mine && s[p] !== ":" && isProgram(name))) return 0;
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
  return p;
}

/** Somebody's name, where nothing but a name stands. Another's than the event's own is another act. */
export function person(r: Line, name: string, a: number, b: number): void {
  if (r.isOwn(name) === "user") r.who((e) => e.numbered("user", name), a, b);
  else r.hole((e) => e.numbered("user", name), a, b);
}
