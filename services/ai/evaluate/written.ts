/**
 * What the exam's file holds of a recording's event (SPEC-039 Amendment 2026-12-29, point 2). The file is in a
 * public repository, so by rule and for no event by hand:
 *
 *   - a public address becomes one of the documentation's, which `rows.ts` changes again when the tool runs;
 *   - the name of a profile or of an account becomes an invented one of its shape, unless it is a role's, and in
 *     every form when any of them shows it as one. The name before an e-mail's `@` is one;
 *   - 32, 40 or 64 hexadecimal digits that stand alone, as a password's hash does, become others;
 *   - and then each line goes through the agent's own first filter, so it is what the agent would send, and so
 *     does what it holds in base64.
 *
 * The same value becomes the same one in every field and every form, and inside a script that the line holds
 * in base64. What cannot be written so is passed over. No value is printed: what is said is counts.
 */
import { createHash } from "node:crypto";
import { isIP } from "node:net";
import { addressKind } from "../src/filter/addresses.js";
import { filterEvent } from "../src/filter/index.js";
import { MARK } from "../src/filter/values.js";
import { LISTED, find } from "../src/filter/words.js";
import type { AgentFilter } from "./agent-filter.js";
import { decodedIn, runsIn } from "./decoded.js";
import {
  DOCUMENTATION,
  type FormEvent,
  MAX_LINE,
  V4,
  formEvent,
  tells,
  tellsOfTest,
} from "./forms.js";
import { type Found, type Write, actOf, asRead } from "./pick.js";
import type { Engine } from "./raises.js";

/** Why a candidate is passed over. */
type Why = "a script" | "the cut" | "its rule" | "it would tell" | "the same act";

const bytesOf = (text: string): Buffer => createHash("sha256").update(text).digest();

/** What each value became, so that the same one becomes the same, and two become two. */
class Given {
  private readonly of = new Map<string, string>();
  private readonly taken = new Set<string>();
  /** `make` gives another at each attempt, or `null` when that one will not do. */
  constructor(private readonly make: (value: string, attempt: number) => string | null) {}
  get size(): number {
    return this.of.size;
  }
  get(value: string): string {
    const key = value.toLowerCase();
    const known = this.of.get(key);
    if (known !== undefined) return known;
    for (let attempt = 0; attempt < 10_000; attempt += 1) {
      const made = this.make(key, attempt);
      if (made === null || made === key || this.taken.has(made)) continue;
      this.taken.add(made);
      this.of.set(key, made);
      return made;
    }
    throw new Error("no other value is left to give");
  }
}

// --- Addresses ---------------------------------------------------------------------------

const V6 = /(?<![\w:.])(?=[^:]*:[^:]*:)[0-9a-f:]{4,39}(?![\w:.])/gi;
const RANGES = ["192.0.2", "198.51.100", "203.0.113"];
const isAnybodys = (ip: string): boolean =>
  isIP(ip) !== 0 && addressKind(ip) === "public" && !DOCUMENTATION.test(ip);

const documentation4 = (ip: string, attempt: number): string => {
  const [a = 0, b = 0] = bytesOf(`${attempt} ${ip}`);
  return `${RANGES[a % RANGES.length]}.${1 + (b % 254)}`;
};
const documentation6 = (ip: string, attempt: number): string => {
  const bytes = bytesOf(`${attempt} ${ip}`);
  const group = (i: number): string => (0x1000 + (bytes.readUInt16BE(i) % 0xf000)).toString(16);
  return `2001:db8:${group(0)}:${group(2)}::${group(4)}`;
};

// --- Digests ------------------------------------------------------------------------------

const DIGITS = /(?<![0-9a-z])(?:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})(?![0-9a-z])/gi;
const otherDigits = (digits: string, attempt: number): string =>
  bytesOf(attempt === 0 ? digits : `${attempt} ${digits}`)
    .toString("hex")
    .slice(0, digits.length);

// --- Names --------------------------------------------------------------------------------

/** What names a role, a computer or a part of Windows, and nobody. */
const ROLES =
  /^(?:adm|admin\d*|admini~\d+|administr(?:ator|ador|ateur)(?:\.[\w-]+)?|root|sysadmin|owner|operator|(?:super)?users?\d*|(?:all|default) users?|default\w*|public|guest|student\d*|analyst|attacker|vagrant|ansible|krbtgt|nt|nt[ -](?:authority|service)|authority|builtin|local|network|system|service|localsystem|(?:local|network) ?service|anonymous logon|(?:dwm|umfd)-\d+|iusr|iwam_\w+|wdagutilityaccount|local ?admin(?:istrator)?s?|domain ?admins?|svc\d*|.*\$)$/i;
/** What stands for a name and is none, or could not be one. */
const NO_NAME = /[%$<>*?"|:\\/\p{Cc}]/u;
const isSomebodys = (name: string): boolean =>
  /\p{L}/u.test(name) && !NO_NAME.test(name) && !ROLES.test(name) && !tellsOfTest(name);

/** Whose accounts are Windows' own, and not of anybody: those of its services. */
const isOfWindows = (domain: string): boolean =>
  /^(?:nt authority|nt service|builtin|iis apppool|window manager|font driver host)$/i.test(domain);

const NAME = "[\\p{L}\\p{N}_][\\p{L}\\p{N}_.~-]{0,63}";
/** The places where nothing but an account stands: what is before its name, and the name. */
const PLACES = {
  /** The folder of a profile: up to what parts it from the next, or alone at the end of a word. */
  profile:
    /((?:^|[\\/])(?:users|documents and settings)[\\/]+)([^\\/"'<>|:*?&;=,()\r\n]{1,64}(?=[\\/])|[^\\/\s"'<>|:*?&;=,()]{1,64})/gi,
  /** `/user:name`, `-u DOMAIN\name`, with their quotes. */
  switch: new RegExp(
    `((?<![\\w/-])(?:--?|/)(?:u|usr|user|username|account|login|ru)(?:[:=]|\\s)\\s*\\\\?["']?(?:[\\w.-]{1,64}\\\\)?)(${NAME})(?![\\w\\\\/:])`,
    "giu",
  ),
  /** `net user name`. */
  user: new RegExp(
    `(\\bnet1?(?:\\.exe)?["']?\\s+user\\s+(?:/\\S+\\s+)*\\\\?["']?)(${NAME})(?![\\w\\\\/:])`,
    "giu",
  ),
  /** `DOMAIN\name`, which a folder and its file look like. */
  domain: new RegExp(`((?<![\\\\/:\\w.%$-])[\\w.-]{1,64}\\\\)(${NAME})(?![\\w\\\\.-])`, "gu"),
  /** `github.com/name/repository`: a person's public name. */
  host: new RegExp(
    `((?<![\\w-])(?:github\\.com|githubusercontent\\.com|gitlab\\.com|bitbucket\\.org|codeberg\\.org)(?::\\d+)?[/:](?:repos/)?)(${NAME})(?=/[\\w.-])`,
    "giu",
  ),
  /** `name@company.com`. */
  mail: /((?<![\w.+-]))([A-Za-z0-9][\w.+-]{0,63})(?=@[A-Za-z0-9-]+\.[A-Za-z0-9.-]*[A-Za-z])/g,
} as const;
/** The account without its domain, and the domain. */
const accountOf = (name: string): string =>
  name.slice(name.lastIndexOf("\\") + 1).replace(/@.*$/, "");
const domainOf = (name: string): string => name.slice(0, Math.max(0, name.lastIndexOf("\\")));

/** The accounts that a text shows where nothing but one stands. A domain is one that the recording tells. */
function shownIn(text: string, domains: ReadonlySet<string>): string[] {
  const at = (re: RegExp): [string, string][] =>
    [...text.matchAll(re)].map(([, before = "", name = ""]) => [before, name.trim()]);
  const isFileOrHost = (name: string): boolean => {
    const end = /\.[^.]+$/.exec(name)?.[0] ?? "";
    return find("extension", end) !== undefined || find("tld", end) !== undefined;
  };
  return [
    ...[PLACES.profile, PLACES.user, PLACES.host, PLACES.mail].flatMap((re) =>
      at(re).map(([, name]) => name),
    ),
    // A switch of one letter is also of what takes a file or a host: `installutil /u a.dll`.
    ...at(PLACES.switch).flatMap(([before, name]) => {
      const domain = /([\w.-]+)\\$/.exec(before)?.[1] ?? "";
      return isFileOrHost(name) || isOfWindows(domain) ? [] : [name];
    }),
    ...at(PLACES.domain).flatMap(([before, name]) =>
      domains.has(before.slice(0, -1).toLowerCase()) ? [name] : [],
    ),
  ];
}

const CONSONANTS = "bcdfghjklmnprstvz";
const VOWELS = "aeiou";
/** A name with a letter for each letter and a digit for each digit, or `null` when it says something. */
function invented(name: string, attempt: number): string | null {
  const bytes = bytesOf(`${attempt} ${name}`);
  let isVowel = false;
  const made = [...name].map((c, i) => {
    const byte = bytes[i % bytes.length] as number;
    if (!/\p{L}/u.test(c)) {
      isVowel = false;
      return /\p{N}/u.test(c) ? String(byte % 10) : c;
    }
    const from = isVowel ? VOWELS : CONSONANTS;
    isVowel = !isVowel;
    return from[byte % from.length] as string;
  });
  const whole = made.join("");
  return LISTED.has(whole) || !isSomebodys(whole) ? null : whole;
}

const escaped = (text: string): string => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
/** The new name with the capitals of the one whose place it takes. */
const asIn = (name: string, made: string): string =>
  [...made].map((c, i) => (/\p{Lu}/u.test([...name][i] ?? "") ? c.toUpperCase() : c)).join("");

/** Any other is a word too: it is changed only where nothing but a name stands. */
const isOnlyAName = (name: string): boolean => name.length > 2 && !LISTED.has(name);

// --- The forms ----------------------------------------------------------------------------

/** The members of an event that hold a value of the recording's, but for the line. */
const TEXTS = [
  "image",
  "parent",
  "process",
  "src_ip",
  "dst_ip",
  "workstation",
  "domain",
  "account",
];
/** Every script that a line holds in base64: those that the filter finds, and what is left of the others. */
const scriptsIn = (line: string, image: string): Set<string> =>
  new Set([...decodedIn(line, image), ...runsIn(line).map(({ held }) => held.script)]);

export interface Writer {
  write: Write;
  /** The accounts that these forms, which it wrote, showed as they were recorded, or that were named beside. */
  namesOf(forms: readonly Pick<Found, "events">[]): Set<string>;
  /** What was changed in them, and how many were passed over: counts, a line each. */
  said(forms: readonly Pick<Found, "events">[]): string[];
}

/** `everywhere` are the names, in lower case, that are somebody's in any form of the file. */
export function writer(
  filter: AgentFilter,
  engine: Pick<Engine, "raisedBy">,
  everywhere: ReadonlySet<string> = new Set(),
): Writer {
  const addresses4 = new Given(documentation4);
  const addresses6 = new Given(documentation6);
  const digits = new Given(otherDigits);
  // What is given is nobody's name, so that none is changed twice.
  const names = new Given((name, attempt) => {
    const made = invented(name, attempt);
    return made !== null && everywhere.has(made) ? null : made;
  });
  const passed = new Map<Why, number>();
  const shown = new WeakMap<object, Set<string>>();

  /** The accounts and the profiles that the form's events name, and those the recording names beside it. */
  function namesIn(found: Found, people: readonly string[]): Set<string> {
    const domains = new Set(people.map((who) => domainOf(who).toLowerCase()));
    const all = people.filter((who) => !isOfWindows(domainOf(who))).map(accountOf);
    for (const event of found.events)
      if (event.class === "logon") {
        all.push(accountOf(event.account));
        domains.add(event.domain.toLowerCase());
      }
    domains.delete("");
    for (const [main, event] of found.events.entries()) {
      const texts = Object.values(event).filter((v) => typeof v === "string");
      if (event.class === "process") texts.push(...scriptsIn(event.line, event.image));
      for (const text of texts) all.push(...shownIn(text, domains));
      // And those that the second filter tells as an account in a line, whatever else it says of it.
      const asked = { ...asRead({ ...found, main }), process_cmd_line_possibly_truncated: false };
      const said = filterEvent(asked, { seen: "never", part_of_day: "night" });
      if (said.sent)
        for (const { placeholder, original } of said.map)
          if (/^<user-\d+>$/.test(placeholder)) all.push(accountOf(original));
    }
    return new Set(all.map((name) => name.toLowerCase()).filter(isSomebodys));
  }

  /** What changes a text: these names, and what is anybody's address or digest. */
  function changer(somebodys: ReadonlySet<string>): (text: string) => string {
    const long = [...somebodys]
      .filter(isOnlyAName)
      .sort((a, b) => b.length - a.length || (a < b ? -1 : 1));
    const anywhere =
      long.length === 0
        ? null
        : new RegExp(
            `(?<![\\p{L}\\p{N}])(?:${long.map(escaped).join("|")})(?![\\p{L}\\p{N}])`,
            "giu",
          );
    const named = (name: string): string => asIn(name, names.get(name));
    return (text) => {
      let said = text;
      for (const place of Object.values(PLACES))
        said = said.replace(place, (all, before: string, name: string) =>
          somebodys.has(name.trim().toLowerCase()) ? before + named(name) : all,
        );
      if (anywhere !== null) said = said.replace(anywhere, named);
      return said
        .replace(DIGITS, (x) => {
          const other = digits.get(x);
          return /[A-F]/.test(x) ? other.toUpperCase() : other;
        })
        .replace(V4, (ip) => (isAnybodys(ip) ? addresses4.get(ip) : ip))
        .replace(V6, (ip) => (isAnybodys(ip) ? addresses6.get(ip) : ip));
    };
  }

  /** The line with its scripts changed inside, or `null` when one cannot be put back in its place. */
  function lineOf(line: string, image: string, change: (text: string) => string): string | null {
    const left = new Set([...scriptsIn(line, image)].filter((x) => change(x) !== x));
    let out = "";
    let from = 0;
    for (const { at, token, held } of runsIn(line)) {
      out += change(line.slice(from, at));
      from = at + token.length;
      const other = change(held.script);
      if (other !== held.script && !held.isWhole) return null;
      out += other === held.script ? token : held.encode(other);
      left.delete(held.script);
    }
    // One that quotes or blanks part in the line is none of its runs.
    return left.size > 0 ? null : out + change(line.slice(from));
  }

  /**
   * The line as the agent would send it. The agent reads the script of PowerShell's own switch, and marks what
   * it hides in the base64 itself. What another base64 holds it sends as it is, and here its text goes through
   * the same filter.
   */
  function rendered(lines: readonly string[]): (string | null)[] {
    const sent = filter(lines).map(({ text }) => text);
    /** One beside a mark is a part of what the agent wrote, and no other can be written there. */
    const runsOf = (line: string) =>
      runsIn(line).map(({ at, token: { length }, held }) => {
        const isMarked = line.endsWith(MARK, at) || line.startsWith(MARK, at + length);
        return { at, length, held, isWhole: held.isWhole && !isMarked };
      });
    const scripts = sent.flatMap((line) => runsOf(line).map(({ held }) => held.script));
    const hidden = new Map(filter(scripts).map((said, i) => [scripts[i], said]));
    return sent.map((line) => {
      let out = "";
      let from = 0;
      for (const { at, length, held, isWhole } of runsOf(line)) {
        const said = hidden.get(held.script);
        if (said?.redacted !== true || said.text === held.script) continue;
        if (!isWhole) return null;
        out += line.slice(from, at) + held.encode(said.text);
        from = at + length;
      }
      return out + line.slice(from);
    });
  }

  function made(found: Found, somebodys: ReadonlySet<string>): Found | Why {
    const change = changer(new Set([...somebodys, ...everywhere]));
    const starts: { event: Extract<FormEvent, { class: "process" }>; isCut: boolean }[] = [];
    const events: FormEvent[] = [];
    for (const event of found.events) {
      const texts = Object.entries(event).map(([name, value]) => [
        name,
        typeof value === "string" && TEXTS.includes(name) ? change(value) : value,
      ]);
      const changed = Object.fromEntries(texts) as FormEvent;
      events.push(changed);
      if (event.class === "logon" && changed.class === "logon") {
        // One that is a word too: here it is an account.
        const name = accountOf(event.account);
        if (isSomebodys(name))
          changed.account = event.account.replace(name, () => asIn(name, names.get(name)));
      }
      if (changed.class !== "process" || event.class !== "process") continue;
      const line = lineOf(event.line, event.image, change);
      if (line === null) return "a script";
      // The service sends no line that is cut, so one that was stays so, and no other becomes one.
      const isCut = event.line.length >= MAX_LINE;
      if (line.length >= MAX_LINE !== isCut) return "the cut";
      changed.line = line.slice(0, MAX_LINE);
      starts.push({ event: changed, isCut });
    }
    const lines = rendered(starts.map(({ event }) => event.line));
    for (const [i, { event, isCut }] of starts.entries()) {
      const line = lines[i] ?? null;
      if (line === null) return "a script";
      if (line.length >= MAX_LINE !== isCut) return "the cut";
      event.line = line.slice(0, MAX_LINE);
    }
    return { ...found, events: events.map((event) => formEvent.parse(event)) };
  }

  const write: Write = ({ act, told, order, people = [], ...found }, rule, taken) => {
    const pass = (why: Why): null => {
      passed.set(why, (passed.get(why) ?? 0) + 1);
      return null;
    };
    const somebodys = namesIn(found, people);
    const form = made(found, somebodys);
    if (typeof form === "string") return pass(form);
    if (!engine.raisedBy({ rule, events: form.events }).includes(form.main))
      return pass("its rule");
    // The documentation's address in a script: the tool puts no other there when it runs.
    if (!told && tells(form).length > 0) return pass("it would tell");
    const now = actOf(form);
    if (taken.some((other) => actOf(other) === now)) return pass("the same act");
    shown.set(form.events, somebodys);
    return form;
  };

  const several = (n: number, one: string, many: string): string => `${n} ${n === 1 ? one : many}`;
  return {
    write,
    namesOf: (forms) => new Set(forms.flatMap(({ events }) => [...(shown.get(events) ?? [])])),
    said: (forms) => {
      const hidden = forms
        .flatMap(({ events }) => events)
        .filter((e) => e.class === "process" && e.line.includes(MARK)).length;
      const all = [...passed.values()].reduce((a, b) => a + b, 0);
      const why = [...passed].map(([reason, n]) => `${reason}: ${n}`).join(", ");
      return [
        `the agent's filter hid something in ${several(hidden, "line", "lines")}`,
        `changed for others: ${several(addresses4.size + addresses6.size, "public address", "public addresses")}, ${several(names.size, "name", "names")} and ${several(digits.size, "run of hexadecimal digits", "runs of hexadecimal digits")}`,
        `passed over because they could not be written, ${all}${all === 0 ? "" : `, for ${why}`}`,
      ];
    },
  };
}
