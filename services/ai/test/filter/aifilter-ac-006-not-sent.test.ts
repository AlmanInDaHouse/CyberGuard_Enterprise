import { afterEach, describe, expect, test, vi } from "vitest";
import {
  type AiEvent,
  type Facts,
  NOT_SENT_REASONS,
  type NotSentReason,
  filterEvent,
  readEvent,
} from "../../src/filter/index.js";
import { FACTS, ORG, connection, launch, logon, shell } from "./support.js";

// SPEC-038, aifilter_ac_006: each reason of §Data contracts §2 has a case that gives it, and no text with
// it. Beside each stands the nearest event that is sent.

const script = (text: string): string =>
  `powershell -enc ${Buffer.from(text, "utf16le").toString("base64")}`;
/** `n` names of files that nobody knows, each read in a few characters and written in some fifty. */
const files = (n: number, from = 0): string =>
  Array.from({ length: n }, (_, k) => {
    const x = k + from;
    return `q${String.fromCharCode(97 + (x % 26))}${String.fromCharCode(97 + (Math.floor(x / 26) % 26))}.txt`;
  }).join(" ");
const folders = (n: number): string =>
  `C:\\${files(n).replaceAll(".txt", "").replaceAll(" ", "\\")}\\x.exe`;

interface Case {
  name: string;
  reason: NotSentReason;
  event: AiEvent;
  /** The nearest that is sent. */
  sent: AiEvent;
}
const CASES: Case[] = [
  {
    name: "a line the agent says may be cut",
    reason: "cut",
    event: shell("whoami /all", { process_cmd_line_possibly_truncated: true }),
    sent: shell("whoami /all", { process_cmd_line_possibly_truncated: false }),
  },
  {
    name: "a process with no kernel record",
    reason: "unavailable",
    event: shell("", { process_kernel_record_unavailable: true }),
    sent: shell("", { process_kernel_record_unavailable: false }),
  },
  {
    name: "a line of more characters than are read",
    reason: "too_long",
    event: shell("a".repeat(4097)),
    sent: shell("a".repeat(4096)),
  },
  {
    name: "a line of more characters than are written",
    reason: "too_long",
    event: shell(files(120)),
    sent: shell(files(60)),
  },
  {
    name: "a path of more characters than are read",
    reason: "too_long",
    event: shell("", { image_file_name: `C:\\${"a".repeat(4094)}`, process_name: "" }),
    sent: shell("", { image_file_name: `C:\\${"a".repeat(4093)}`, process_name: "" }),
  },
  {
    name: "a path of more characters than are written",
    reason: "too_long",
    event: shell("", { image_file_name: folders(60), process_name: "" }),
    sent: shell("", { image_file_name: folders(25), process_name: "" }),
  },
  {
    name: "a parent's path of more characters than are written",
    reason: "too_long",
    event: shell("", { parent_image: folders(60) }),
    sent: shell("", { parent_image: folders(25) }),
  },
  {
    name: "a process's name of more characters than are read",
    reason: "too_long",
    event: shell("", { process_name: "a".repeat(4097) }),
    sent: shell("", { process_name: "a".repeat(4096) }),
  },
  {
    name: "a script of more characters than are written",
    reason: "too_long",
    event: shell(script(files(120))),
    sent: shell(script(files(60))),
  },
  {
    name: "a third encoded script",
    reason: "too_long",
    event: shell(["Get-Date", "Get-Process", "Get-Service"].map(script).join(" & ")),
    sent: shell(["Get-Date", "Get-Process"].map(script).join(" & ")),
  },
  {
    name: "a whole text over its bound, each of its fields inside its own",
    reason: "too_long",
    event: shell(`${script(files(70))} & ${script(files(70, 70))}`, {
      image_file_name: folders(25),
      process_name: "",
      parent_image: folders(25),
    }),
    sent: shell(script(files(70)), {
      image_file_name: folders(25),
      process_name: "",
      parent_image: folders(25),
    }),
  },
  {
    name: "a logon's workstation of more characters than are read",
    reason: "too_long",
    event: logon({ src_hostname: "a".repeat(257) }),
    sent: logon({ src_hostname: "a".repeat(256) }),
  },
  {
    name: "an account of more characters than are read",
    reason: "too_long",
    event: logon({ user_name: "a".repeat(257) }),
    sent: logon({ user_name: "a".repeat(256) }),
  },
];

const bare = (r: object): string => JSON.stringify(r);
/** Whether a result is a reason and nothing else; compared here, so that a failure prints no text. */
const only = (r: object, reason: NotSentReason): boolean =>
  bare(r) === bare({ sent: false, reason });

afterEach(() => {
  vi.doUnmock("../../src/closed/index.js");
  vi.resetModules();
});

describe("aifilter_ac_006 (not sent)", () => {
  test("aifilter_ac_006 (not sent): an event's own reasons, before any act and with no text", () => {
    const faults: string[] = [];
    for (const c of CASES) {
      if (!only(filterEvent(c.event, FACTS), c.reason)) faults.push(`${c.name}: the text`);
      if (!only(readEvent(ORG, c.event), c.reason)) faults.push(`${c.name}: the reading`);
      if (!filterEvent(c.sent, FACTS).sent) faults.push(`${c.name}: the nearest is not sent`);
      if (!readEvent(ORG, c.sent).sent) faults.push(`${c.name}: the nearest is not read`);
    }
    expect(faults).toEqual([]);
  });

  test("aifilter_ac_006 (not sent): a fact outside its set is a failure of the filter", () => {
    const bad: [string, Facts][] = [
      ["seen", { seen: "often" as Facts["seen"], part_of_day: "night" }],
      ["part_of_day", { seen: "here", part_of_day: "unknown" as Facts["part_of_day"] }],
      ["no fact", {} as Facts],
      [
        "the name of a member every object has",
        { seen: "constructor" as Facts["seen"], part_of_day: "night" },
      ],
    ];
    for (const [name, facts] of bad) {
      expect(only(filterEvent(shell("whoami"), facts), "filter_failed"), name).toBe(true);
      const r = readEvent(ORG, shell("whoami"));
      expect(r.sent, name).toBe(true);
      if (r.sent) expect(only(r.write(facts), "filter_failed"), name).toBe(true);
    }
    expect(filterEvent(shell("whoami"), FACTS).sent).toBe(true);
  });

  test("aifilter_ac_006 (not sent): an exception inside the filter is a reason, and throws nothing", () => {
    const broken = (over: Partial<AiEvent>, key: string): AiEvent =>
      Object.defineProperty({ ...over } as AiEvent, key, {
        enumerable: true,
        get: () => {
          throw new TypeError("the test's own");
        },
      });
    const events: [string, AiEvent][] = [
      ["a line that cannot be read", broken(launch(""), "process_command_line")],
      ["a logon whose account cannot be read", broken(logon(), "user_name")],
      ["a connection whose address cannot be read", broken(connection(), "dst_ip")],
      ["a class that is none of the three", { ...shell("whoami"), class_uid: 9999 }],
    ];
    for (const [name, event] of events) {
      expect(only(filterEvent(event, FACTS), "filter_failed"), name).toBe(true);
      expect(only(readEvent(ORG, event), "filter_failed"), `${name}, read`).toBe(true);
    }
    expect(filterEvent(launch("whoami"), FACTS).sent).toBe(true);
  });

  test("aifilter_ac_006 (not sent): a script that nobody can read whole is a reason, and a part of it no text", () => {
    const script = Buffer.from("Get-Date; Get-Process", "utf16le").toString("base64");
    const unread = {
      "one character too few": script.slice(0, -1),
      "a sign that base64 has not": `${script.slice(0, 20)}*${script.slice(20)}`,
      "a variable": "$qz",
      "a sum of two texts": `('${script.slice(0, 20)}'+'${script.slice(20)}')`,
    };
    for (const [name, typed] of Object.entries(unread)) {
      const event = launch(`powershell -nop -enc ${typed}`);
      expect(only(filterEvent(event, FACTS), "filter_failed"), name).toBe(true);
      expect(only(readEvent(ORG, event), "filter_failed"), `${name}, read`).toBe(true);
    }
    expect(filterEvent(launch(`powershell -nop -enc ${script}`), FACTS).sent).toBe(true);
  });

  test("aifilter_ac_006 (not sent): a text the checker refuses does not leave", async () => {
    // The filter writes no such text that anybody knows of, so its checker is changed for one that refuses.
    vi.resetModules();
    const asked: unknown[] = [];
    vi.doMock("../../src/closed/index.js", () => {
      const whyNotClosed = (text: unknown): string => {
        asked.push(text);
        return "the test refuses it";
      };
      return { whyNotClosed, isClosed: (text: unknown) => whyNotClosed(text) === null };
    });
    const { filterEvent: filter, readEvent: read } = await import("../../src/filter/index.js");
    expect(only(filter(shell("whoami"), FACTS), "not_closed")).toBe(true);
    // Told at the reading or at the writing, and not a text at either.
    const r = read(ORG, shell("whoami"));
    expect(only(r.sent ? r.write(FACTS) : r, "not_closed")).toBe(true);
    // It was asked about the whole text that would have left.
    expect(asked.some((t) => typeof t === "string" && t.startsWith("class: process\n"))).toBe(true);
  });

  test("aifilter_ac_006 (not sent): the reasons are the five of the table", () => {
    expect([...NOT_SENT_REASONS].sort()).toEqual(
      ["cut", "filter_failed", "not_closed", "too_long", "unavailable"].sort(),
    );
    const given = new Set<string>(CASES.map((c) => c.reason));
    expect([...given, "not_closed", "filter_failed"].sort()).toEqual([...NOT_SENT_REASONS].sort());
    expect(filterEvent(launch("whoami"), FACTS).sent).toBe(true);
  });
});
