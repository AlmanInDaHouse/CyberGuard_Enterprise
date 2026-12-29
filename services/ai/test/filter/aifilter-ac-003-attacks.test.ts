import { describe, expect, test } from "vitest";
import { isClosed } from "../../src/closed/index.js";
import { type AiEvent, filterEvent } from "../../src/filter/index.js";
import { ACCEPTED, put } from "./accepted.js";
import { COMMON_NAMES } from "./people.js";
import {
  FACTS,
  PLACEHOLDER,
  actOf,
  clear,
  field,
  fixture,
  launch,
  line,
  says,
  textOf,
  wrong,
} from "./support.js";

// SPEC-038, aifilter_ac_003: the eight findings of the first attack and the nine of the second (ADR-0024,
// *Evidence*), and those of the third (the Amendment 2026-12-29), one test each, with the attackers' cases and
// others of the same shape.

interface Case {
  name: string;
  line: string;
}
interface First {
  numbers: Case[];
  letters: (Case & { spells: string[] })[];
  switches: (Case & { words: string[] })[];
  secrets: (Case & { secret: string })[];
  urls: (Case & { digits: string })[];
  crash: { name: string; unit: string }[];
  long: { name: string; unit: string }[];
  acts: Pair[];
}
interface Pair {
  name: string;
  lines: [string, string];
}
interface Second {
  absorbed: (Pair & { reads: [string, string] })[];
  spans: Pair[];
  whole: (Case & { reads: string; user?: string; image?: string })[];
  decoys: (Case & { reads: string; image?: string; parent?: string })[];
  decoyActs: Pair[];
  accounts: Pair[];
  accountsRead: (Case & { reads?: string; never?: string })[];
  client: (Case & { event: Partial<AiEvent> })[];
  likes: Case[];
  whichActs: Pair[];
  secrets: (Case & { secret: string })[];
  powershell: (Case & { reads: string })[];
  cases: Pair[];
}
const ONE = fixture<First>("first-attack.json");
const TWO = fixture<Second>("second-attack.json");
/** A case of the third attack: what the text must say, what must not leave, or why the event gives no text. */
interface Third extends Case {
  told?: string[];
  never?: string[];
  reason?: string;
  event?: Partial<AiEvent>;
  /** The text as it is, read by a person once. */
  reads?: string;
  /** One of the attacker's or of the reviewer's own; the rest are its neighbours. */
  found?: true;
}
const THREE = fixture<Record<string, Third[]>>("third-attack.json");
const FOUR = fixture<Record<string, Third[]>>("fourth-attack.json");

const act = (typed: string, over?: Partial<AiEvent>): string => actOf(launch(typed, over));
const twoActs = (c: Pair): boolean => act(c.lines[0]) !== act(c.lines[1]);
const oneText = (c: Pair): boolean => textOf(launch(c.lines[0])) === textOf(launch(c.lines[1]));
/** Whether the checker, alone, would let a line through that a broken filter wrote. */
const passes = (written: string): boolean =>
  isClosed(put(ACCEPTED.process, "command_line", written));
const image = (over: Partial<AiEvent>): string =>
  field(textOf(launch("", { parent_image: "", ...over })), "image");

describe("aifilter_ac_003 (the first attack's findings)", () => {
  test("aifilter_ac_003 (first, 1): a telephone or an identity number does not leave in pieces of three digits", () => {
    expect(wrong(ONE.numbers, (c) => clear(c.line).replace(/\D/g, "").length < 7)).toEqual([]);
    expect(passes("PING -a 612 -b 345 -c 678")).toBe(false);
    expect(passes("PING -a 612 -b 345 -c")).toBe(true);
  });

  test("aifilter_ac_003 (first, 2): nobody spells with one letter at a time, by drives or by switches", () => {
    const spelled = (typed: string): string =>
      (clear(typed).match(/(?<![A-Za-z0-9])[A-Za-z](?![A-Za-z0-9])/g) ?? []).join("").toLowerCase();
    expect(
      wrong(ONE.letters, (c) => {
        const letters = spelled(c.line);
        return c.spells.every((w) => !letters.includes(w));
      }),
    ).toEqual([]);
    for (const w of ["whoami R: A: T: E:", "whoami -r -a -t -e", "whoami -n -o -w"])
      expect(passes(w)).toBe(false);
    expect(passes("whoami -s 1 -a 2 -y")).toBe(false);
    expect(passes("whoami -n -o")).toBe(true);
  });

  test("aifilter_ac_003 (first, 3): a switch that reads as a word passes only after a program that takes it", () => {
    expect(
      wrong(ONE.switches, (c) => {
        const left = clear(c.line)
          .toLowerCase()
          .split(/[^a-z]+/);
        return c.words.every((w) => !left.includes(w.toLowerCase()));
      }),
    ).toEqual([]);
    expect(passes("whoami -LowThreatDefaultAction")).toBe(false);
    // After its own command it still says what is done.
    expect(
      clear('powershell -c "Get-ChildItem -Recurse -Filter x"').includes(
        "Get-ChildItem -Recurse -Filter",
      ),
    ).toBe(true);
  });

  test("aifilter_ac_003 (first, 4): a secret that is a word of the list goes whole, where its name says it is one", () => {
    expect(wrong(ONE.secrets, (c) => !clear(c.line).toLowerCase().includes(c.secret))).toEqual([]);
  });

  test("aifilter_ac_003 (first, 5): the start of a password in a URL is not taken for a port", () => {
    expect(wrong(ONE.urls, (c) => !clear(c.line).includes(c.digits))).toEqual([]);
    expect(clear("curl.exe http://h.example:8080/x").includes(":8080/")).toBe(true);
  });

  test("aifilter_ac_003 (first, 6): a line made to break the filter is not lost in silence, and gives no text", () => {
    const faults: string[] = [];
    for (const c of ONE.crash)
      for (const n of [1000, 4000, 8000, 16_000, 32_000]) {
        const r = filterEvent(launch(`tool.exe ${c.unit.repeat(n)}a`), FACTS);
        const well = n < 4080 ? r.sent && isClosed(r.text) : !r.sent && r.reason === "too_long";
        if (!well) faults.push(`${c.name}, ${n}`);
      }
    expect(faults).toEqual([]);
  });

  test("aifilter_ac_003 (first, 7): what leaves has a bound, whatever comes, and so has the time it takes", () => {
    const faults: string[] = [];
    for (const c of ONE.long)
      for (const n of [4096, 32_767]) {
        const long = c.unit.repeat(Math.ceil(n / c.unit.length)).slice(0, n);
        for (const e of [
          launch(long),
          launch("whoami", { image_file_name: `C:\\${long}`.slice(0, n) }),
        ]) {
          const t0 = performance.now();
          const r = filterEvent(e, FACTS);
          const ms = performance.now() - t0;
          if (r.sent ? r.text.length > 8192 : r.reason !== "too_long")
            faults.push(`${c.name}, ${n}`);
          if (ms > 1000) faults.push(`${c.name}, ${n}: ${ms.toFixed(0)} ms`);
        }
      }
    expect(faults).toEqual([]);
    expect(passes("whoami ".repeat(1000))).toBe(false);
  });

  test("aifilter_ac_003 (first, 8): two acts the text cannot tell apart are two acts", () => {
    expect(wrong(ONE.acts, (c) => oneText(c) && twoActs(c))).toEqual([]);
  });
});

describe("aifilter_ac_003 (the second attack's findings)", () => {
  test("aifilter_ac_003 (second, 1): a name in a path takes in no word after a blank: each is read, and is in the act", () => {
    expect(
      wrong(
        TWO.absorbed,
        (c) => twoActs(c) && c.lines.every((l, k) => line(l).includes(c.reads[k] as string)),
      ),
    ).toEqual([]);
    // In quotes the name is one, and its blanks keep it in the act.
    expect(wrong(TWO.spans, twoActs)).toEqual([]);
    expect(
      wrong(TWO.whole, (c) =>
        line(c.line, { user_name: c.user ?? null, image_file_name: c.image ?? "" }).includes(
          c.reads,
        ),
      ),
    ).toEqual([]);
  });

  test("aifilter_ac_003 (second, 2): a path with a chosen folder hides no word of the list anywhere else", () => {
    expect(
      wrong(TWO.decoys, (c) =>
        line(c.line, {
          image_file_name: c.image ?? "",
          parent_image: c.parent ?? null,
        }).includes(c.reads),
      ),
    ).toEqual([]);
    expect(wrong(TWO.decoyActs, twoActs)).toEqual([]);
    // The system's word is believed: the user, the computer and the domain go wherever they stand.
    expect(line("tool.exe qzalpha", { user_name: "qzalpha" }).endsWith(" <user-1>")).toBe(true);
    expect(/chrome/i.test(line("ping chrome", { computer: "chrome" }))).toBe(false);
  });

  test("aifilter_ac_003 (second, 3): what follows -u is an account only after a program that takes one, and the act keeps which", () => {
    expect(wrong(TWO.accounts, twoActs)).toEqual([]);
    expect(
      wrong(TWO.accountsRead, (c) => {
        const out = line(c.line);
        return (
          (c.reads === undefined || out.includes(c.reads)) &&
          (c.never === undefined || !out.includes(c.never))
        );
      }),
    ).toEqual([]);
    // The event's own user is nobody in the act.
    expect(act("runas /user:alpha", { user_name: "alpha" })).toBe(
      act("runas /user:bravo", { user_name: "bravo" }),
    );
  });

  test("aifilter_ac_003 (second, 4): an event whose line may be cut, or was not read, gives no text", () => {
    const cut = launch("whoami /all", { process_cmd_line_possibly_truncated: true });
    const why = (e: AiEvent): string => {
      const r = filterEvent(e, FACTS);
      return r.sent || "text" in r ? "sent" : r.reason;
    };
    expect(why(cut)).toBe("cut");
    const unread = launch("", { process_kernel_record_unavailable: true });
    expect(why(unread)).toBe("unavailable");
    const known = {
      process_cmd_line_possibly_truncated: false,
      process_kernel_record_unavailable: false,
    };
    expect(filterEvent(launch("whoami /all", known), FACTS).sent).toBe(true);
    // An empty line that was read is known to be empty.
    expect(filterEvent(launch("", known), FACTS).sent).toBe(true);
    for (const flag of ["command_line_truncated", "command_line_unavailable"])
      expect(isClosed(put(ACCEPTED.process, "flags", flag))).toBe(false);
    expect(isClosed(put(ACCEPTED.process, "flags", "command_line_redacted"))).toBe(true);
  });

  test("aifilter_ac_003 (second, 5): the client's own domains say no brand, and a name that lives inside a network never does", () => {
    expect(
      wrong(TWO.client, (c) => !textOf(launch(c.line, c.event)).includes("looks-like")),
    ).toEqual([]);
    // Another's still does, for the same client, and for an account of Microsoft's.
    const other = { computer: "WS7.dropbox-qz.local", user_domain: "MicrosoftAccount" };
    expect(
      line("curl https://micros0ft-login.xyz/a", other).includes("looks-like=microsoft.com"),
    ).toBe(true);
    // The names of the cases do look like a brand's where they are nobody's of the event.
    for (const x of ["dropbox", "netflix"])
      expect(
        line(`curl https://portal.${x}-qz.es/a`, { computer: "WS7" }).includes(
          `looks-like=${x}.com`,
        ),
      ).toBe(true);
  });

  test("aifilter_ac_003 (second, 6): what a name resembles tells no person's name", () => {
    expect(wrong(TWO.likes, (c) => !line(c.line).includes("like="))).toEqual([]);
    expect(/%PROFILE%\\<user-1>\\/.test(line((TWO.likes.at(-1) as Case).line))).toBe(true);
    const near = COMMON_NAMES.filter((x) =>
      [`C:\\work\\${x}\\a`, `C:\\work\\${x}.exe`, `C:\\work\\${x}.docx`, `\\\\srv\\${x}\\a`].some(
        (l) => line(l).includes("like="),
      ),
    );
    expect(near).toEqual([]);
    // A program that imitates one of Windows' still says so, and so does a folder.
    expect(
      image({ image_file_name: "C:\\work\\svch0st.exe" }).endsWith(" like=svchost.exe>.exe"),
    ).toBe(true);
    expect(line("C:\\Windows\\System33\\a.txt").includes(" like=System32>\\")).toBe(true);
    const said = (like: string): string =>
      `C:\\<name-1 length=5-8 kind=letters random=no like=${like}>`;
    expect(isClosed(put(ACCEPTED.process, "image", said("Media")))).toBe(false);
    expect(isClosed(put(ACCEPTED.process, "image", said("Windows")))).toBe(true);
  });

  test("aifilter_ac_003 (second, 7): another person's address, or another computer, is another act", () => {
    expect(wrong(TWO.whichActs, (c) => twoActs(c) && oneText(c))).toEqual([]);
    // The event's own are nobody's.
    expect(act("dir \\\\ws-a\\q", { computer: "WS-A" })).toBe(
      act("dir \\\\ws-bcd\\q", { computer: "WS-BCD" }),
    );
  });

  test("aifilter_ac_003 (second, 8): a secret made of the list's words goes, however its value or its name is written", () => {
    expect(
      wrong(
        TWO.secrets,
        (c) => !line(c.line).replace(PLACEHOLDER, " ").toLowerCase().includes(c.secret),
      ),
    ).toEqual([]);
    // What PowerShell writes with a bracket is no secret's value.
    expect(wrong(TWO.powershell, (c) => line(c.line).includes(c.reads))).toEqual([]);
  });

  test("aifilter_ac_003 (second, 9): a switch in capitals is another switch, in the act and not in the text", () => {
    expect(wrong(TWO.cases, (c) => twoActs(c) && oneText(c))).toEqual([]);
  });
});

describe("aifilter_ac_003 (the third attack's findings)", () => {
  /** What an event says of its line, its scripts and, when the case is of it, its image. */
  const said = (c: Third): string => {
    const text = textOf(launch(c.line, c.event));
    const [own, decoded] = [field(text, "command_line"), field(text, "decoded")];
    return [
      ...(c.event === undefined ? [] : [`image: ${field(text, "image")}`]),
      own,
      ...(decoded === "" ? [] : [`decoded: ${decoded}`]),
    ].join("\n");
  };
  const isRight = (c: Third): boolean => {
    if (c.reason !== undefined) {
      const r = filterEvent(launch(c.line, c.event), FACTS);
      return !r.sent && r.reason === c.reason;
    }
    const text = said(c).replace(/<newline>/g, "\n");
    const left = text.replace(PLACEHOLDER, " ").toLowerCase();
    return (
      (c.told ?? []).every((w) => text.toLowerCase().includes(w.toLowerCase())) &&
      (c.never ?? []).every((w) => !says(left, w)) &&
      (c.reads === undefined || said(c) === c.reads)
    );
  };
  const ABOUT: Record<string, string> = {
    S1: "what says yes or no stands only as the value of a parameter, after a command that takes it",
    H1: "a script in base64 is read whole, as PowerShell gets it, or the event gives no text",
    H2: "the script is looked for past the quotes, commas and brackets before it",
    H3: "a script is read whatever its alphabet",
    H4: "a command after an `&` is no part of an address nor of a computer's name",
    H5: "in quotes a program with no ending has its words",
    H6: "a program by its path with no ending is told as the file it is",
    H7: "a program that a variable holds is told, whatever the variable is called",
    H8: "a program's switches are its own, and not a later command's",
    H9: "a command glued to cmd's switch is told",
    H10: "a group that every Windows or every domain has is told by its name, and a person's SID is not",
    H12: "cmd's own switch spends no letter",
    L1: "a password after an account goes whole, however the account is written",
    L2: "the value of a secret goes when its name is another argument",
    L3: "a tool's own switch for a secret, by either lead",
    L4: "a computer is one behind each of the kernel's names for the network",
    C1: "the last part of a path or of a key that names a secret hides what follows",
    F3: "nothing before a key is left out in silence",
  };
  const ABOUT_FOUR: Record<string, string> = {
    T1: "what follows a folder named as a secret, after a blank, is another argument",
    T2: "what a key of the registry runs is told, whatever its value is called",
    T3: "an address is held by the quotes that are open there, and by no others",
    T4: "the switch for a script is read without its quotes",
    T5: "a command glued to cmd's switch is told when the image alone says that it is cmd",
    T6: "what cmd's variable holds and a command begins is told",
    T8: "no parameter says that something is known good",
    T10: "the switches of a script are its own",
    T12: "a password after an account goes whatever the account is made of",
    R3: "a line break before a script is a blank",
    R4: "a name and its value are of one command, whatever signs its quotes hold",
    R5: "of cmd's switch that says that a command follows, one is spared for each cmd",
    R6: "a password that begins by a slash is one",
    R7: "what is read of a script with a mark is told beside it, or nothing is",
    R9: "a value in quotes goes to their end",
    V1: "a short number that is the value of a listed switch is told, whatever words come after it",
  };
  for (const [name, cases, about] of [
    ["third", THREE, ABOUT],
    ["fourth", FOUR, ABOUT_FOUR],
  ] as const) {
    test(`aifilter_ac_003 (${name}): every finding has its own cases, and three or more beside them`, () => {
      expect(Object.keys(cases).sort()).toEqual(Object.keys(about).sort());
      const all = Object.entries(cases);
      const asks = (c: Third): boolean => (c.reason ?? c.told ?? c.never) !== undefined;
      expect(all.flatMap(([, l]) => l.filter((c) => !asks(c)))).toEqual([]);
      const own = (l: Third[]): number => l.filter((c) => c.found === true).length;
      expect(all.filter(([, l]) => own(l) < 1 || l.length - own(l) < 3).map(([id]) => id)).toEqual(
        [],
      );
    });
    for (const [id, what] of Object.entries(about))
      test(`aifilter_ac_003 (${name}, ${id}): ${what}`, () => {
        expect(wrong(cases[id] ?? [], isRight)).toEqual([]);
      });
  }
});
