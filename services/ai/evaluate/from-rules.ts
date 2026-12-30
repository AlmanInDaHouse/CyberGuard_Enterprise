/**
 * Makes `events/tune-attacks.json` of the repository's own cases, `rules/tests/*.test.json` (SPEC-039
 * Amendment 2026-12-29, point 2): the cases that match their rule. They were written with the rules and the
 * list was fitted to them, so they set the weights and judge nothing.
 *
 *   tsx evaluate/from-rules.ts
 *
 * A case says what its rule reads and no more. What the agent would also send is filled by one rule for
 * all of them:
 *
 * - a path in the device form is written with its drive, `C:`;
 * - a start with no line has its own path between quotes, as Windows gives one that is opened by hand;
 * - a start with no parent is the desktop's, `explorer.exe`;
 * - what `services.exe` starts is of the system, and any other of a person;
 * - a logon has one invented account and one invented domain;
 * - the first form of a rule is in working hours, the second at night and the third on a weekend.
 *
 * It prints counts and rules, and no case.
 */
import { readFileSync, readdirSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { z } from "zod";
import { notSimulated } from "./check-forms.js";
import { type Attacks, type FormEvent, MAX_EVENTS } from "./forms.js";
import { type Candidate, asText, candidateOf, fileOf, pick } from "./pick.js";
import { type Engine, loadEngine } from "./raises.js";
import { knownBy } from "./said.js";

const CASES = new URL("../../../rules/tests/", import.meta.url);
export const TUNE_FILE = new URL("./events/tune-attacks.json", import.meta.url);

const text = z.string().min(1).nullish();
const number = z.number().int().nullish();
const fieldsSchema = z.looseObject({
  Image: text,
  ParentImage: text,
  CommandLine: text,
  Initiated: z.enum(["true", "false"]).nullish(),
  SourceIp: text,
  SourcePort: number,
  DestinationIp: text,
  DestinationPort: number,
  EventID: number,
  LogonType: number,
  Status: text,
  SubStatus: text,
  IpAddress: text,
  WorkstationName: text,
  AuthenticationPackageName: text,
  TargetUserName: text,
});
type Fields = z.infer<typeof fieldsSchema>;
const entrySchema = fieldsSchema.extend({
  offset_ms: z.number(),
  agent: z.string().optional(),
  repeat: z.number().int().optional(),
});
const fileSchema = z.looseObject({
  rule: z.string(),
  cases: z.array(
    z.looseObject({
      name: z.string(),
      event: fieldsSchema.optional(),
      expected_match: z.boolean().optional(),
      /** Of a rule that counts: its events in order, and the places where it fires. */
      events: z.array(entrySchema).optional(),
      fires_at: z.array(z.number().int()).optional(),
    }),
  ),
});

const DESKTOP = "C:\\Windows\\explorer.exe";
const WHEN = ["working-hours", "night", "weekend"] as const;

const drive = (path: string): string => path.replace(/^\\Device\\HarddiskVolume\d+\\/i, "C:\\");

/** The case's event as the agent would send it. */
function eventOf(e: Fields): FormEvent {
  if (e.EventID != null) {
    return {
      class: "logon",
      type: e.LogonType ?? 3,
      outcome: e.EventID === 4624 ? "success" : "failure",
      status: e.Status ?? "",
      sub_status: e.SubStatus ?? "",
      auth: e.AuthenticationPackageName ?? "",
      src_ip: e.IpAddress ?? "",
      workstation: e.WorkstationName ?? "",
      account: e.TargetUserName ?? "jgarcia",
      domain: "OFICINA",
    };
  }
  if (e.DestinationIp != null) {
    return {
      class: "network",
      process: e.Image == null ? null : drive(e.Image),
      direction: e.Initiated === "false" ? "inbound" : "outbound",
      src_ip: e.SourceIp ?? "192.168.1.20",
      src_port: e.SourcePort ?? 50_123,
      dst_ip: e.DestinationIp,
      dst_port: e.DestinationPort ?? 445,
    };
  }
  const image = drive(e.Image ?? "");
  const parent = e.ParentImage == null ? DESKTOP : drive(e.ParentImage);
  return {
    class: "process",
    image,
    parent,
    line: e.CommandLine ?? `"${image}"`,
    user: /\\services\.exe$/i.test(parent) ? "system" : "person",
  };
}

/** The events of a case that counts, up to the first where its rule fires, on that one's computer. */
function eventsOf(entries: z.infer<typeof entrySchema>[], firesAt: number): FormEvent[] {
  const all = entries.flatMap((e) =>
    Array.from({ length: e.repeat ?? 1 }, () => ({ agent: e.agent ?? "a", event: eventOf(e) })),
  );
  const last = all[firesAt];
  return all
    .slice(0, firesAt + 1)
    .filter((x) => x.agent === last?.agent)
    .map((x) => x.event)
    .slice(-MAX_EVENTS);
}

/** The candidates of each rule, and how many cases match it. */
export function fromRules(engine: Engine, folder: URL = CASES): Map<string, Candidate[]> {
  const found = new Map<string, Candidate[]>();
  for (const name of readdirSync(folder)
    .filter((f) => f.endsWith(".test.json"))
    .sort()) {
    const { rule, cases } = fileSchema.parse(
      JSON.parse(readFileSync(new URL(name, folder), "utf8")),
    );
    const mine: Candidate[] = [];
    for (const [i, c] of cases.entries()) {
      const [firesAt] = c.fires_at ?? [];
      const events =
        c.event !== undefined && c.expected_match === true
          ? [eventOf(c.event)]
          : c.events !== undefined && firesAt !== undefined
            ? eventsOf(c.events, firesAt)
            : [];
      const main = events.length - 1;
      // What was filled could keep the rule from seeing it: such a case is none.
      if (main < 0 || !engine.raises(events, main).includes(rule)) continue;
      const from = { file: `rules/tests/${name}`, place: i + 1 };
      const what = "a case of the rule's own tests, with what the agent would also send";
      const order = String(i).padStart(4, "0");
      mine.push(candidateOf({ what, when: "working-hours", events, main, from }, order));
    }
    found.set(rule, mine);
  }
  return found;
}

/** What every event of every case is known by, whether the case matches its rule or not. */
export function casesKnown(engine: Engine, folder: URL = CASES): Set<string> {
  const known = new Set<string>();
  for (const name of readdirSync(folder).filter((f) => f.endsWith(".test.json"))) {
    const { cases } = fileSchema.parse(JSON.parse(readFileSync(new URL(name, folder), "utf8")));
    for (const { event, events = [] } of cases)
      for (const e of event === undefined ? events : [event]) {
        if (e.Image == null && e.DestinationIp == null && e.EventID == null) continue;
        const form = { what: "a case", when: "night", events: [eventOf(e)], main: 0 } as const;
        for (const x of knownBy({ ...form, events: [...form.events] }, engine)) known.add(x);
      }
  }
  return known;
}

export function tuneAttacks(engine: Engine, beyond: ReadonlySet<string>): Attacks {
  const forms = pick(fromRules(engine)).map((form) => ({
    ...form,
    when: WHEN[form.form - 1] ?? "working-hours",
  }));
  return fileOf("tune", forms, beyond);
}

if (fileURLToPath(import.meta.url).toLowerCase() === (process.argv[1] ?? "").toLowerCase()) {
  const engine = await loadEngine();
  const file = tuneAttacks(engine, notSimulated());
  writeFileSync(TUNE_FILE, asText(file));
  const rules = new Set([...file.attacks, ...file.beyond].map((f) => f.rule));
  console.log(
    `${file.attacks.length} forms of attacks and ${file.beyond.length} beyond the simulator, of ${rules.size} rules`,
  );
  for (const id of engine.ids) if (!rules.has(id)) console.log(`with none: ${id}`);
}
