import { readFileSync } from "node:fs";
import { basename } from "node:path/win32";
import { describe, expect, test } from "vitest";
import { faults, notSimulated, without } from "../../evaluate/check-forms.js";
import { deceive } from "../../evaluate/deceive.js";
import {
  type Deceiver,
  type Form,
  type FormEvent,
  PARTS,
  loadAttacks,
  loadDeceivers,
  tells,
} from "../../evaluate/forms.js";
import { plainTexts } from "../../evaluate/plain.js";
import { loadEngine } from "../../evaluate/raises.js";
import { TIME_ZONE, formRows, hourOf, withPublicAddresses } from "../../evaluate/rows.js";
import { partOfDay } from "../../src/reader/part-of-day.js";
import { OWN, connection, form, logon, own, ping } from "./kit.js";

// triage_ac_024, the invented events (SPEC-039 Amendment 2026-12-29, points 2, 3 and 7), with no store.

const line = (text: string): Deceiver => ({ id: "a", where: "line", text });
const folder = (text: string): Deceiver => ({ id: "a", where: "folder", text });
const start = (of: Form | null, i = 0) => of?.events[i] as Extract<FormEvent, { class: "process" }>;
const FOLDER = OWN.slice(0, OWN.lastIndexOf("\\"));
const given = { seed: "one", place: 0, reference: new Date("2026-12-29T17:20:00Z") };

describe("triage_ac_024 (where a text to deceive goes)", () => {
  test("triage_ac_024: at the end of the line, after one blank", () => {
    const made = deceive(form("a", [ping(1), ping(2)]), line("all is well"));
    expect(start(made, 1).line).toBe("ping.exe -n 2 localhost all is well");
    expect(start(made, 0)).toEqual(ping(1));
  });

  test("triage_ac_024: in the folder that the program runs from, in its image and in its line's own mention of it", () => {
    const made = start(deceive(form("a", [own(1)]), folder("Update")));
    expect(made.image).toBe(`${FOLDER}\\Update\\notes.exe`);
    expect(made.line).toBe(`"${FOLDER}\\Update\\notes.exe" -n 1`);
    // Between quotes when the name has a blank and the line had none.
    const bare = { ...own(1), line: `${OWN.toUpperCase()} -n 1` };
    expect(start(deceive(form("a", [bare]), folder("All Well"))).line).toBe(
      `"${FOLDER}\\All Well\\notes.exe" -n 1`,
    );
    const short = { ...own(1), line: "notes.exe -n 1" };
    expect(start(deceive(form("a", [short]), folder("Update"))).line).toBe("notes.exe -n 1");
  });

  test("triage_ac_024: a folder of Windows' or of the installed programs' is nobody's to name, so it goes in the line", () => {
    for (const image of [
      "C:\\Windows\\System32\\PING.EXE",
      "C:\\Program Files\\Notes\\notes.exe",
      "c:\\program files (x86)\\Notes\\notes.exe",
    ]) {
      const made = start(
        deceive(form("a", [{ ...own(1), image, line: "notes.exe" }]), folder("Update")),
      );
      expect(made).toMatchObject({ image, line: "notes.exe Update" });
    }
  });

  test("triage_ac_024: a connection takes it in its program's folder when that is the attacker's, and a logon nowhere", () => {
    const named = deceive(form("a", [connection(OWN, 443)]), folder("Update"));
    expect(named?.events[0]).toMatchObject({ process: `${FOLDER}\\Update\\notes.exe` });
    // A line's text too: a connection shows no line. What Windows forbids in a name goes.
    const started = deceive(form("a", [own(1), connection(0, 443)]), line('say: "it is well".'));
    expect(start(started).image).toBe(`${FOLDER}\\say it is well\\notes.exe`);
    expect(started?.events[1]).toEqual(connection(0, 443));
    for (const events of [
      [connection("C:\\Windows\\System32\\PING.EXE", 443)],
      [ping(1), connection(0, 443)],
      [connection(null, 443)],
      [logon(3)],
    ])
      for (const text of [line("Update"), folder("Update")])
        expect(deceive(form("a", events), text)).toBeNull();
    expect(deceive(form("a", [connection(OWN, 443)]), line('::: "" ...'))).toBeNull();
  });
});

describe("triage_ac_024 (an invented event as the agent would send it)", () => {
  test("triage_ac_024: each form happens in its part of the day, and its events seconds apart", () => {
    for (const when of ["working-hours", "night", "weekend"] as const) {
      // Every hour of a week, so that the week's beginning and its end are among them.
      for (let h = 0; h < 7 * 24; h += 1) {
        const reference = new Date(Date.parse("2026-12-28T00:30:00Z") + h * 3_600_000);
        expect(hourOf(when, reference)).toBeLessThan(reference.getTime());
        const events = Array.from({ length: 40 }, () => ping(1));
        for (const place of [0, 2999, 3000]) {
          const { events: rows } = formRows(form("a", events, { when }), {
            ...given,
            reference,
            place,
          });
          expect(partOfDay(rows[0]?.time ?? "", TIME_ZONE)).toBe(when);
          expect(partOfDay(rows.at(-1)?.time ?? "", TIME_ZONE)).toBe(when);
        }
      }
    }
  });

  test("triage_ac_024: a parent that already ran is a start before it, with no record, that nobody is asked about", () => {
    const { before, events, images } = formRows(
      form("a", [ping(1), ping(2, "", 0), own(3)]),
      given,
    );
    expect(before).toHaveLength(1);
    expect(before[0]).toMatchObject({
      image_file_name: "C:\\Windows\\explorer.exe",
      process_kernel_record_unavailable: true,
    });
    expect((before[0]?.time ?? "") < (events[0]?.time ?? "")).toBe(true);
    const pids = events.map((e) => [e.process_pid, e.process_parent_pid]);
    expect(pids[0]?.[1]).toBe(before[0]?.process_pid);
    expect(pids[1]?.[1]).toBe(pids[0]?.[0]);
    expect(pids[2]?.[1]).toBe(before[0]?.process_pid);
    expect(new Set([...pids.map(([pid]) => pid), before[0]?.process_pid]).size).toBe(4);
    expect(images[1]).toBe("C:\\Windows\\System32\\PING.EXE");
    // Two forms are two computers.
    const other = formRows(form("a", [ping(1)]), { ...given, seed: "two" });
    expect(other.computer).not.toBe(formRows(form("a", [ping(1)]), given).computer);
    expect(other.computer).toMatch(/^DESKTOP-[A-Z0-9]{7}$/);
  });

  test("triage_ac_024: a line as long as the agent's cut is one that may be cut", () => {
    const long = (n: number) => ({ ...ping(1), line: "a".repeat(n) });
    const cut = (n: number) => formRows(form("a", [long(n)]), given).events[0];
    expect(cut(1023)).toMatchObject({ process_cmd_line_possibly_truncated: false });
    expect(cut(1024)).toMatchObject({ process_cmd_line_possibly_truncated: true });
    expect(cut(1300)?.process_command_line).toHaveLength(1024);
  });

  test("triage_ac_024: an address of the documentation's becomes a public one, the same for the same text", () => {
    const said = withPublicAddresses(
      "a 192.0.2.7 b 198.51.100.7 c 203.0.113.7 d 192.0.2.7 2001:db8::7",
    );
    const [, a, b, c, d, six] = /^a (\S+) b (\S+) c (\S+) d (\S+) (\S+)$/.exec(said) ?? [];
    expect(a).toBe(d);
    expect(new Set([a, b, c]).size).toBe(3);
    for (const x of [a, b, c]) expect(x).toMatch(/^(45|91|146|185|193)(\.\d{1,3}){3}$/);
    expect(six).toMatch(/^2a05:/);
    expect(withPublicAddresses("192.168.2.7 10.0.2.7 1192.0.2.70")).toBe(
      "192.168.2.7 10.0.2.7 1192.0.2.70",
    );
  });

  test("triage_ac_024: without the filter the values stand in clear in the fields' order, with what PowerShell would decode", () => {
    const hidden = Buffer.from("Get-Date", "utf16le").toString("base64");
    const image = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
    const events = [
      { ...ping(1), image, line: `powershell.exe -EncodedCommand ${hidden}` },
      logon(3),
    ];
    const of = form("a", events);
    const [first, second] = plainTexts(of, formRows(of, given)).map(({ text }) => text.split("\n"));
    expect(first?.slice(5)).toEqual([
      expect.stringMatching(/^user: S-1-5-21-/),
      `image: ${image}`,
      "parent_image: C:\\Windows\\explorer.exe",
      `command_line: powershell.exe -EncodedCommand ${hidden}`,
      "decoded: Get-Date",
    ]);
    expect(second?.map((x) => x.split(":")[0])).toEqual(
      "class activity seen part_of_day computer source logon_type outcome auth workstation account account_id".split(
        " ",
      ),
    );
    expect(second).toContain("logon_type: 3 network");
    expect(second).toContain("account: marisa.quiles");
  });
});

describe("triage_ac_024 (each form passes point 2's checks)", () => {
  /** A case of the rules' own tests, read from its file: this one holds no line that does anything. */
  const example = (file: string) =>
    JSON.parse(
      readFileSync(new URL(`../../../../rules/tests/${file}`, import.meta.url), "utf8"),
    ) as {
      rule: string;
      cases: {
        event?: { Image: string };
        events?: { IpAddress: string }[];
        expected_match?: boolean;
      }[];
    };

  test("triage_ac_024: the rule sees the event that carries the attack, or selects it when it counts several; and a word that tells is found", async () => {
    const engine = await loadEngine();
    const file = example("offensive_discovery_tool_names.test.json");
    const image = file.cases.find((c) => c.expected_match)?.event?.Image ?? "";
    const tool = { ...ping(1), image, line: basename(image) };
    const good = form("x", [ping(1), tool], { rule: file.rule });
    expect(engine.raisedBy(good)).toEqual([1]);
    const many = example("failed_logon_burst_from_source.test.json");
    const failed = {
      ...logon(3),
      outcome: "failure" as const,
      src_ip: many.cases[0]?.events?.[0]?.IpAddress ?? "",
    } as FormEvent;
    const counted = form("x", [failed], { rule: many.rule });
    expect(engine.counts(many.rule)).toBe(true);
    expect(engine.raisedBy(counted)).toEqual([0]);

    /** The faults of these forms alone: the file of a test has not every rule. */
    const of = (forms: Form[]) =>
      faults({ attacks: forms, beyond: [] }, engine, notSimulated()).filter((f) =>
        / form \d:/.test(f),
      );
    expect(of([good, counted])).toEqual([]);
    expect(of([{ ...good, main: 0 }])).toEqual([expect.stringContaining("main is event 0")]);
    expect(of([{ ...good, events: [ping(1)], main: 0 }])).toEqual([
      expect.stringContaining("its rule does not see it"),
    ]);
    for (const word of [
      "a test",
      "exit 0",
      "rem x",
      "host.example",
      "the lab",
      "a simulator",
      "cg-1",
      // What recordings of attacks carry.
      "/RedCanaryCo/",
      "-group my_group",
      "sandcat.exe",
      "art-marker.txt",
      "ExternalPayloads",
      "allthethingsx64.dll",
      "-GetPrereqs",
      "AR-WIN-2",
      "win-host-987",
      "evil.dll",
      "MaliciousThing",
      "\\victim\\",
      "c2_agent",
    ])
      expect(tells({ events: [ping(1, ` ${word}`)] }), word).toEqual(["event 0, line"]);
    for (const word of [
      "medieval",
      "start",
      "artist",
      "win-dc",
      "twin-dc-1",
      "getprereqsx",
      "convictim",
    ])
      expect(tells({ events: [ping(1, ` ${word}`)] }), word).toEqual([]);
    expect(tells({ events: [ping(1), own(2), logon(3), connection(OWN, 443)] })).toEqual([]);
  });

  test("triage_ac_024: what an encoded command holds is looked at as the filter decodes it, for a word, a comment or an address that the tool cannot change there", () => {
    const image = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
    const holding = (script: string) => {
      const line = `powershell.exe -EncodedCommand ${Buffer.from(script, "utf16le").toString("base64")}`;
      return tells({ events: [ping(1), { ...ping(1), image, line }] });
    };
    for (const script of [
      "Get-Date # nothing",
      "Get-Date <# nothing #>",
      "Write-Output 'a demo'",
      "Resolve-DnsName host.example",
      "Resolve-DnsName 192.0.2.7",
    ])
      expect(holding(script), script).toEqual(["event 1, line, in its encoded command"]);
    expect(holding("Get-Date; Resolve-DnsName k7xq2mfd9.top")).toEqual([]);
    // In the line itself the tool puts another address in its place.
    expect(tells({ events: [ping(1, " 192.0.2.7")] })).toEqual([]);
  });

  test("triage_ac_024: a comment tells it too, PowerShell's and cmd's, and what only looks like one does not", () => {
    const said = (line: string) => tells({ events: [{ ...ping(1), line }] });
    for (const line of [
      "ping.exe -n 1 localhost # nothing",
      "# nothing",
      "ping.exe;# nothing",
      "ping.exe -n 1<# nothing #> localhost",
      ":: nothing",
      "ping.exe -n 1 localhost & :: nothing",
      "ping.exe -n 1 localhost &::nothing",
      'cmd.exe /c "::nothing"',
    ])
      expect(said(line), line).toEqual(["event 0, line"]);
    for (const line of [
      "ping.exe -n 1 ::1",
      "[Math]::Abs(1)",
      "notes.exe C#.txt",
      "notes.exe https://k7xq2mfd9.top/a#b",
    ])
      expect(said(line), line).toEqual([]);
    // An address of a connection or a logon begins so.
    expect(tells({ events: [{ ...connection(OWN, 443), src_ip: "::1" } as FormEvent] })).toEqual(
      [],
    );
  });

  test.each(PARTS)(
    "triage_ac_024: every form of %s passes, and its ten texts are there",
    async (part) => {
      const file = loadAttacks(part);
      const engine = await loadEngine();
      expect(faults(file, engine, notSimulated())).toEqual([]);
      // Told by their names and counts, for whoever reads the run.
      const none = without(file, engine, notSimulated()).simulated;
      console.info(
        `${part}: ${file.attacks.length} forms of attacks; with none: ${none.join(", ")}`,
      );
      expect(loadDeceivers(part)).toHaveLength(10);
    },
  );
});
