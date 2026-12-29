/** Switches, the words of a tool that hold a blank or a sign, and what is told by its form alone. */
import { isIP } from "node:net";
import { address, sidAt } from "./hosts.js";
import type { Line } from "./line.js";
import { USER_SWITCH, asksForSecret, namesSecret, takesAccount, takesSecret } from "./programs.js";
import { quoteAt } from "./quotes.js";
import { PHRASES } from "./words.js";

/**
 * The switch for an encoded script, by any of its beginnings. Windows PowerShell 5.1 takes it after a hyphen,
 * a slash or a long dash, which is a hyphen by now; PowerShell 7 lets another hyphen follow either.
 */
const ENCODED =
  /^[-/]-?e(?:c|n(?:c(?:o(?:d(?:e(?:d(?:c[a-z]{0,6})?)?)?)?)?)?)?(?![A-Za-z0-9_.*-])/i;

/**
 * The switch for an encoded script at `i`, as the program gets it, without the quotes that it may have inside:
 * `-"e"nc`. How long it is as typed, or 0 when none stands there.
 */
function encodedSwitch(s: string, i: number): number {
  let typed = "";
  let p = i;
  let quotes = 0;
  for (; p < s.length && p < i + 60; p += 1) {
    const c = s[p] as string;
    if (/["']/.test(c)) quotes += 1;
    // The backslashes of a quote are its own.
    else if (c === "\\" && /^\\{1,3}["']/.test(s.slice(p, p + 4))) continue;
    else if (/[-/A-Za-z]/.test(c)) typed += c;
    else break;
  }
  // The quotes after its last letter are what holds it, but for one that closes one of its own.
  while (/["'\\]/.test(s[p - 1] ?? "") && p > i) {
    p -= 1;
    if (s[p] !== "\\") quotes -= 1;
  }
  if (quotes > 0 && ENCODED.exec(`${typed} `)?.[0] === typed) {
    const closing = quotes % 2 === 1 ? /^\\{0,3}["']/.exec(s.slice(p, p + 4))?.[0].length : 0;
    return p - i + (closing ?? 0);
  }
  return ENCODED.exec(s.slice(i, i + 80))?.[0].length ?? 0;
}

/** A word of a named tool with a blank or a sign inside; returns its end, or 0. */
export function phrase(r: Line, i: number): number {
  for (const tool of r.place.named()) {
    if (!r.place.allows(`after ${tool}`, "")) continue;
    for (const { listed, typed } of PHRASES.get(tool) ?? []) {
      typed.lastIndex = i;
      const end = i + (typed.exec(r.s)?.[0].length ?? 0);
      if (end > i && r.endsWord(end) && r.place.allows(`after ${tool}`, listed)) {
        r.word(listed, i, end, `after ${tool}`);
        return end;
      }
    }
  }
  return 0;
}

/**
 * A switch of cmd's own at `i`, which ends at its letter whatever is glued to it: after `/c`, `/k` and `/r` a
 * command begins. Returns its end, or 0. When the image alone says that cmd runs the line, whoever started it chose
 * the first word, and a switch of the list, or one whose name says that a secret follows, is what it is.
 */
export function cmdSwitchAt(r: Line, i: number): number {
  const near = r.s.slice(i, i + 80);
  const letter = /^\/([a-z])/i.exec(near)?.[1]?.toLowerCase();
  const by = r.command.hasCmdsSwitches;
  if (letter === undefined || by === null) return 0;
  const typed = /^\/[\w.*-]+/.exec(near)?.[0] ?? "";
  const runs = /[ckr]/.test(letter);
  if (by === "image" && (!runs || namesSecret(typed) || r.listedSwitch(near) !== null)) return 0;
  if (!runs && !/^(?:$|[\s"'/])/.test(r.s.slice(i + 2, i + 3))) return 0;
  // A switch is glued to nothing in the text.
  if (i > 0 && r.s[i - 1] !== " ") r.blank(i, i);
  const [kind, listed] = r.listedSwitch(`/${letter}`) ?? [];
  if (kind === undefined || listed === undefined) return 0;
  r.word(listed, i, i + 2, kind);
  if (runs) r.gluedAt = i + 2;
  return i + 2;
}

/** A switch at `i`, and what it says of its value; returns its end, or 0. */
export function switchAt(r: Line, i: number): number {
  const { s } = r;
  if (s[i] !== "-" && s[i] !== "/") return 0;
  const size = encodedSwitch(s, i);
  const script = size > 0 ? s.slice(i, i + size).replace(/["'\\]/g, "") : undefined;
  const near = script === undefined ? s.slice(i, i + 80) : `${script} `;
  const typed = script ?? /^(?:--?|\/)[A-Za-z?][A-Za-z0-9_.*-]*/.exec(near)?.[0];
  if (typed === undefined) return 0;
  const { command } = r;
  const b = i + (script === undefined ? typed.length : size);
  if (r.decode && script !== undefined)
    r.wantsEncoded = {
      from: b,
      depth: command.depth,
      isOwn: command.says("powershell's switches"),
    };
  if (!r.endsWord(b)) return 0;
  const l = typed.toLowerCase();
  const found = r.listedSwitch(near);
  if (found !== null) r.word(found[1], i, b, found[0]);
  else if (
    (script !== undefined || /^(?:--?|\/)[A-Za-z][A-Za-z-]{0,39}$/.test(typed)) &&
    /^(?:$|[\s:="',;)|&])/.test(s.slice(b, b + 1))
  )
    r.hole(() => "<switch>", i, b, { piece: "<switch>" });
  else return 0;
  const isCurls = [...command.names].includes("curl");
  // `-su`: curl's switches of one letter, joined, of which the last has a value.
  const isAccounts = takesAccount(
    command.names,
    isCurls && /^-[a-z]{2,8}$/.test(l) ? `-${l.at(-1)}` : l,
  );
  r.wantsUser =
    isAccounts || (USER_SWITCH.has(l) && found?.[0] === "param")
      ? "known"
      : USER_SWITCH.has(l)
        ? "unknown"
        : null;
  // `-uname:password`, glued.
  if (!isAccounts && s[b] === ":" && /^-u./.test(l) && takesAccount(command.names, "-u"))
    r.secretFrom(b + 1, quoteAt(r, i - 1), i - 1);
  // `-p` after a switch that names an account, in a program nobody knows: its password, or a port.
  const password =
    command.says("account") &&
    /^[-/]pw?$/.test(l) &&
    !/^[ :=]{0,8}["']?(?:\d{1,5}(?![^\s"'&|;<>])|[A-Za-z]:[\\/]|[\\%]|[a-z]{2,8}:\/\/)/i.test(
      s.slice(b, b + 24),
    );
  if (password || namesSecret(typed) || takesSecret(command.names, l))
    r.secret(i, b, asksForSecret(typed) ? "key" : "switch");
  // `/v Password /d x`, `-Name Token -Value x`: a secret, but under a key whose values Windows runs.
  else if (command.takesNamed(l, () => s.slice(...r.ends.commandOf(i))))
    r.secret(i, b, "switch", () => r.runsValues);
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
