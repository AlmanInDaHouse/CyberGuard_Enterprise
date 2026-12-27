/** Switches, the words of a tool that hold a blank or a sign, and what is told by its form alone. */
import { isIP } from "node:net";
import { address, sidAt } from "./hosts.js";
import type { Line } from "./line.js";
import { USER_SWITCH, asksForSecret, namesSecret, takesAccount, takesSecret } from "./programs.js";
import { PHRASES, lower } from "./words.js";

const ENCODED =
  /^[-/](?:e|ec|en|enc|enco|encod|encode|encoded|encodedc[a-z]{0,6}|encodedcommand)$/i;

/** A word of a named tool with a blank or a sign inside; returns its end, or 0. */
export function phrase(r: Line, i: number): number {
  for (const tool of r.place.named()) {
    if (!r.place.allows(`after ${tool}`, "")) continue;
    for (const [low, listed] of PHRASES.get(tool) ?? []) {
      const end = i + low.length;
      const text = r.s.slice(i, end);
      if (text.length === low.length && lower(text) === low && r.ends(end)) {
        r.word(listed, i, end, `after ${tool}`);
        return end;
      }
    }
  }
  return 0;
}

/** A switch at `i`, and what it says of its value; returns its end, or 0. */
export function switchAt(r: Line, i: number): number {
  const { s } = r;
  if (s[i] !== "-" && s[i] !== "/") return 0;
  const near = s.slice(i, i + 80);
  const typed = /^(?:--?|\/)[A-Za-z?][A-Za-z0-9_.*-]*/.exec(near)?.[0];
  if (typed === undefined) return 0;
  const b = i + typed.length;
  if (r.decode && ENCODED.test(typed)) r.wantsEncoded = true;
  if (!r.ends(b)) return 0;
  const l = typed.toLowerCase();
  const found = r.listedSwitch(near);
  if (found !== null) r.word(found[1], i, b, found[0]);
  else if (
    /^(?:--?|\/)[A-Za-z][A-Za-z-]{0,39}$/.test(typed) &&
    /^(?:$|[\s:="',;)|&])/.test(s.slice(b, b + 1))
  )
    r.hole(() => "<switch>", i, b, { piece: "<switch>" });
  else return 0;
  r.wantsUser = !USER_SWITCH.has(l)
    ? null
    : found?.[0] === "param" || takesAccount(r.programs, l)
      ? "known"
      : "unknown";
  // `-p` after a switch that names an account, in a program nobody knows: its password, or a port.
  const password =
    r.named &&
    /^[-/]pw?$/.test(l) &&
    !/^[ :=]{0,8}["']?(?:\d{1,5}(?![^\s"'&|;<>])|[A-Za-z]:[\\/]|[\\%]|[a-z]{2,8}:\/\/)/i.test(
      s.slice(b, b + 24),
    );
  if (password || namesSecret(typed) || takesSecret(r.programs, l))
    r.secret(i, b, asksForSecret(typed) ? "key" : "switch");
  else if (/^(?:--?|\/)version$/.test(l)) r.version(i, b, "switch");
  return b;
}

/** An address, a SID or a GUID at `i`; returns its end, or 0. */
export function literal(r: Line, i: number): number {
  const near = r.s.slice(i, i + 200);
  let m =
    /^(?:\d{1,3}\.){3}\d{1,3}(?![\w.-])/.exec(near) ??
    /^(?=[0-9a-f:.]*:[0-9a-f:.]*:)[0-9a-f:.]{2,45}(?![\w])/i.exec(near);
  if (m !== null && isIP(m[0]) !== 0 && address(r, m[0], i, i + m[0].length))
    return i + m[0].length;
  m = /^S-1-\d{1,3}(?:-\d{1,10}){1,15}(?![\w-])/i.exec(near);
  if (m !== null && sidAt(r, m[0], i, i + m[0].length)) return i + m[0].length;
  m =
    /^(?:\{[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\}|[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}(?![\w-]))/i.exec(
      near,
    );
  if (m !== null) {
    r.hole(() => "<guid>", i, i + m[0].length);
    return i + m[0].length;
  }
  return 0;
}
