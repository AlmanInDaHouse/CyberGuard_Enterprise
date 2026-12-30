/**
 * Makes `events/exam-attacks.json` of recordings of attacks that others made and published (SPEC-039
 * Amendment 2026-12-29, point 2; `events/NOTICE.md`): the starts, the connections and the logons in them
 * that raise a rule in the production engine.
 *
 *   tsx evaluate/from-recordings.ts --recordings <folder> --agent-filter <program>
 *
 * What it reads is fixed: `events/exam-recordings.json` names the project's commit and each file with its
 * digest and what became of it. The folder holds those files and their `index.json`, and one that differs in
 * any is refused. All of it is anybody's text: it is read by `event-xml.ts`, and by `event-text.ts` where a
 * collector wrote the message in words, and nothing that an event says is opened, looked up or run. It prints
 * counts, rules and the names of the project's files, and nothing of an event.
 *
 * What the exam is over is nobody's choice: the forms are picked by `pick.ts`, in the end by the digest of
 * each event as it was recorded. None says what a case of `rules/tests/` says, and no two say the same
 * (`said.ts`). What the file holds of one is what the agent would send of it, with other names and addresses
 * in place of its own (`written.ts`).
 */
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { z } from "zod";
import { partOfDay } from "../src/reader/part-of-day.js";
import { type AgentFilter, agentFilter } from "./agent-filter.js";
import { notSimulated } from "./check-forms.js";
import { hasRecords, parseRecord, recordsIn } from "./event-text.js";
import { type LoggedEvent, MOST_CHARACTERS, eventsIn, parseEvent } from "./event-xml.js";
import { type Attacks, type Form, type FormEvent, MAX_LINE, formEvent, tells } from "./forms.js";
import { casesKnown } from "./from-rules.js";
import {
  type Candidate,
  type Found as Written,
  asText,
  candidateOf,
  fileOf,
  pick,
} from "./pick.js";
import { type Engine, loadEngine } from "./raises.js";
import { Refusal } from "./refusal.js";
import { askedOf, knownBy } from "./said.js";
import { writer } from "./written.js";

export const EXAM_FILE = new URL("./events/exam-attacks.json", import.meta.url);

const file = z.looseObject({
  /** Under the folder, and nowhere else. */
  path: z
    .string()
    .regex(/^[A-Za-z0-9_][A-Za-z0-9_./-]*\.(?:log|json)$/)
    .refine(
      (path) => !path.split("/").some((part) => part === ".." || part === "." || part === ""),
    ),
  sha256: z.string().regex(/^[0-9a-f]{64}$/),
});
const commit = z.string().regex(/^[0-9a-f]{40}$/);
const indexSchema = z.looseObject({ commit, files: z.array(file) });

/** What became of a file: read; passed over, since it holds no event of Windows; or not there to read. */
const OUTCOMES = ["read", "another product's", "missing"] as const;
const inputSchema = z.strictObject({
  project: z.url(),
  commit,
  files: z.array(file.extend({ outcome: z.enum(OUTCOMES) }).strict()),
});
/** The recordings of the exam, which are fixed. */
export type Input = z.infer<typeof inputSchema>;
export const loadInput = (): Input =>
  inputSchema.parse(
    JSON.parse(readFileSync(new URL("./events/exam-recordings.json", import.meta.url), "utf8")),
  );

const SYSMON = "Microsoft-Windows-Sysmon";
const SECURITY = "Microsoft-Windows-Security-Auditing";
/** The events that the agent would send of, by who writes them. */
const KINDS: Readonly<Record<string, string>> = {
  [`${SYSMON} 1`]: "start",
  [`${SYSMON} 3`]: "connection",
  [`${SECURITY} 4688`]: "start",
  [`${SECURITY} 4624`]: "logon",
  [`${SECURITY} 4625`]: "logon",
};

/** An event of a recording as the agent would send it, and what its parent or its process is known by. */
interface Taken {
  event: FormEvent;
  /** Sysmon's name of the process, and of the one that started it: no two processes have one. */
  guid: string | null;
  from: string | null;
  /** `YYYY-MM-DD HH:MM:SS`, UTC. */
  time: string;
  place: number;
  digest: string;
  /** The accounts that the event names, `DOMAIN\name` or a name, and `DOMAIN\` for a domain. */
  people: string[];
}
/** The members of an event that name an account, and those that name a domain. */
const PEOPLE = ["User", "ParentUser", "SubjectUserName", "TargetUserName"];
const DOMAINS = ["SubjectDomainName", "TargetDomainName"];

const DRIVE = /^[A-Za-z]:\\/;
/** A path with its drive, or `null`: a program that a log could not name has none. */
const imageOf = (path: string | undefined): string | null =>
  path !== undefined && DRIVE.test(path) ? path : null;
const guidOf = (guid: string | undefined): string | null =>
  guid !== undefined && /^\{[0-9a-fA-F-]{36}\}$/.test(guid) && /[1-9a-fA-F]/.test(guid)
    ? guid.toLowerCase()
    : null;

function userOf(name: string): Extract<FormEvent, { class: "process" }>["user"] {
  const [, domain = "", user = ""] = /^(?:(.*)\\)?([^\\]*)$/.exec(name) ?? [];
  if (/^system$/i.test(user) || user.endsWith("$")) return "system";
  // The Security log tells the domain in another member.
  if (/^nt (?:authority|service)$/i.test(domain) || /^(?:local|network) service$/i.test(user))
    return "service";
  return /^administrator$/i.test(user) ? "administrator" : "person";
}

function startOf(
  image: string | null,
  parent: string | null,
  line: string,
  user: string,
): FormEvent | null {
  if (image === null || line === "") return null;
  // As the source cuts it, which the agent says and the service does not send.
  return { class: "process", image, parent, line: line.slice(0, MAX_LINE), user: userOf(user) };
}

function connectionOf(d: ReadonlyMap<string, string>): FormEvent | null {
  const port = (name: string): number => {
    const value = d.get(name) ?? "";
    return /^\d{1,5}$/.test(value) ? Number(value) : -1;
  };
  return {
    class: "network",
    process: imageOf(d.get("Image")),
    direction: d.get("Initiated") === "false" ? "inbound" : "outbound",
    src_ip: d.get("SourceIp") ?? "",
    src_port: port("SourcePort"),
    dst_ip: d.get("DestinationIp") ?? "",
    dst_port: port("DestinationPort"),
  };
}

const said = (value: string | undefined): string =>
  value === undefined || value === "-" ? "" : value;
const logonOf = (id: number, d: ReadonlyMap<string, string>): FormEvent => ({
  class: "logon",
  type: Number(d.get("LogonType") ?? -1),
  outcome: id === 4624 ? "success" : "failure",
  status: said(d.get("Status")).toLowerCase(),
  sub_status: said(d.get("SubStatus")).toLowerCase(),
  auth: said(d.get("AuthenticationPackageName")),
  src_ip: said(d.get("IpAddress")),
  workstation: said(d.get("WorkstationName")),
  account: d.get("TargetUserName") ?? "",
  domain: said(d.get("TargetDomainName")),
});

/** The event as the agent would send it, or `null` when it lacks what the agent would have. */
function eventOf({ provider, id, data: d }: LoggedEvent): FormEvent | null {
  const kind = `${provider} ${id}`;
  const event =
    kind === `${SYSMON} 1`
      ? startOf(
          imageOf(d.get("Image")),
          imageOf(d.get("ParentImage")),
          d.get("CommandLine") ?? "",
          d.get("User") ?? "",
        )
      : kind === `${SECURITY} 4688`
        ? startOf(
            imageOf(d.get("NewProcessName")),
            imageOf(d.get("ParentProcessName")),
            d.get("CommandLine") ?? "",
            d.get("SubjectUserName") ?? "",
          )
        : kind === `${SYSMON} 3`
          ? connectionOf(d)
          : logonOf(id, d);
  const parsed = formEvent.safeParse(event);
  return parsed.success ? parsed.data : null;
}

export interface Counts {
  /** Files of each outcome. */
  files: Record<(typeof OUTCOMES)[number], number>;
  /** By who wrote them and their number, whatever they are. */
  kinds: Record<string, number>;
  /** Events told in words that are none of the three that are read so. */
  inWords: number;
  /** Begun as an event and not of its form; longer than what is read; and lines that are of none. */
  notUnderstood: number;
  tooLong: number;
  otherLines: number;
  /** Of the kinds that are taken: connections that the rules do not read, those that lack a path with a
   *  drive, a line or a port, and the rest. */
  notTcp: number;
  lacking: number;
  taken: number;
}

interface Logged {
  logged: LoggedEvent;
  place: number;
  digest: string;
}
const digestOf = (text: string): string => createHash("sha256").update(text).digest("hex");

/** Every event of a recording that is understood, in its order, whatever it is. */
function* eventsOf(text: string, counts: Counts): Generator<Logged> {
  let place = 0;
  const other = (): void => {
    counts.otherLines += 1;
  };
  /** Those of a stretch that holds XML. */
  function* inXml(stretch: string): Generator<Logged> {
    for (const piece of eventsIn(stretch, other)) {
      place += 1;
      if (!("xml" in piece)) counts.tooLong += 1;
      else {
        const logged = parseEvent(piece.xml);
        if (logged === null) counts.notUnderstood += 1;
        else yield { logged, place, digest: digestOf(piece.xml) };
      }
    }
  }
  if (!hasRecords(text)) return yield* inXml(text);
  const { before, records } = recordsIn(text);
  yield* inXml(before);
  for (const whole of records) {
    // A file can hold both forms: what begins as XML on a line of its own is no part of the record.
    const xml = whole.search(/^<Event[\s>]/m);
    const record = xml < 0 ? whole : whole.slice(0, xml);
    place += 1;
    const told = record.length > MOST_CHARACTERS ? "too long" : parseRecord(record);
    if (told === "too long") counts.tooLong += 1;
    else if (told === "other") counts.inWords += 1;
    else if (told === "not understood") counts.notUnderstood += 1;
    else yield { logged: told, place, digest: digestOf(record) };
    if (xml >= 0) yield* inXml(whole.slice(xml));
  }
}

/** The events of a recording that the agent would send of, in its order; `null` when it holds none of Windows. */
function read(text: string, counts: Counts): Taken[] | null {
  const all: Taken[] = [];
  let any = false;
  const before = counts.inWords + counts.notUnderstood + counts.tooLong;
  for (const { logged, place, digest } of eventsOf(text, counts)) {
    any = true;
    const kind = `${logged.provider} ${logged.id}`;
    counts.kinds[kind] = (counts.kinds[kind] ?? 0) + 1;
    if (KINDS[kind] === undefined) continue;
    if (KINDS[kind] === "connection" && logged.data.get("Protocol")?.toLowerCase() !== "tcp") {
      counts.notTcp += 1;
      continue;
    }
    const event = eventOf(logged);
    if (event === null) {
      counts.lacking += 1;
      continue;
    }
    counts.taken += 1;
    const { data } = logged;
    const isStart = event.class === "process";
    all.push({
      event,
      guid: isStart ? guidOf(data.get("ProcessGuid")) : null,
      from: guidOf(data.get(isStart ? "ParentProcessGuid" : "ProcessGuid")),
      time: (data.get("UtcTime") ?? logged.written).replace("T", " ").slice(0, 19),
      place,
      digest,
      people: [
        ...PEOPLE.flatMap((name) => data.get(name) ?? []),
        ...DOMAINS.flatMap((name) => (data.has(name) ? [`${data.get(name)}\\`] : [])),
      ],
    });
  }
  const isOfWindows = any || counts.inWords + counts.notUnderstood + counts.tooLong > before;
  return isOfWindows ? all : null;
}

/**
 * The event with the start of its parent, or of its process, before it, when the recording has it, and
 * the accounts that both name.
 */
function withParent(
  taken: Taken,
  starts: ReadonlyMap<string, Taken>,
): { events: FormEvent[]; people: string[] } {
  const { event, people } = taken;
  const alone = { events: [event], people };
  const parent = taken.from === null ? undefined : starts.get(taken.from);
  if (parent?.event.class !== "process" || parent === taken || parent.time > taken.time)
    return alone;
  const image =
    event.class === "process" ? event.parent : event.class === "network" ? event.process : null;
  if (typeof image !== "string" || image.toLowerCase() !== parent.event.image.toLowerCase())
    return alone;
  return {
    events: [
      parent.event,
      event.class === "process" ? { ...event, parent: 0 } : ({ ...event, process: 0 } as FormEvent),
    ],
    people: [...parent.people, ...people],
  };
}

export interface Found {
  counts: Counts;
  commit: string;
  candidates: Map<string, Candidate[]>;
}

/** Refuses a folder that says it holds other files than those of the input, or of another commit. */
function sameAs(input: Input, folder: string): void {
  const index = indexSchema.parse(JSON.parse(readFileSync(join(folder, "index.json"), "utf8")));
  if (index.commit !== input.commit) throw new Refusal("the recordings are of another commit");
  const named = new Set(index.files.map((f) => `${f.sha256} ${f.path}`));
  const wanted = new Set(input.files.map((f) => `${f.sha256} ${f.path}`));
  const lacking = [...wanted].filter((f) => !named.has(f)).length;
  const more = [...named].filter((f) => !wanted.has(f)).length;
  if (lacking + more > 0)
    throw new Refusal(
      `the recordings are not those of the exam: ${lacking} of them are not named, and ${more} others are`,
    );
}

/** The bytes of a file of the input, or a refusal when they are not there or are others. */
function bytesOf(folder: string, { path, sha256 }: Input["files"][number]): Buffer {
  let bytes: Buffer;
  try {
    bytes = readFileSync(join(folder, ...path.split("/")));
  } catch {
    throw new Refusal(`a recording is not there: ${path}`);
  }
  if (createHash("sha256").update(bytes).digest("hex") !== sha256)
    throw new Refusal(`a recording is another: ${path}`);
  return bytes;
}

/** Every event of the recordings that raises a rule, by the rule. */
export function fromRecordings(folder: string, engine: Engine, input: Input): Found {
  sameAs(input, folder);
  const counts: Counts = {
    ...{ files: { read: 0, "another product's": 0, missing: 0 }, kinds: {}, inWords: 0 },
    ...{ notUnderstood: 0, tooLong: 0, otherLines: 0, notTcp: 0, lacking: 0, taken: 0 },
  };
  const candidates = new Map<string, Candidate[]>([...engine.ids].map((id) => [id, []]));
  for (const file of input.files) {
    const { path, outcome } = file;
    counts.files[outcome] += 1;
    // One that was not there is not looked for: with it, the exam would be another.
    if (outcome === "missing") continue;
    const all = read(bytesOf(folder, file).toString("utf8"), counts);
    if ((all === null) !== (outcome === "another product's"))
      throw new Refusal(`a recording does not hold what the input says: ${path}`);
    if (all === null) continue;
    const starts = new Map(all.flatMap((t) => (t.guid === null ? [] : [[t.guid, t] as const])));
    for (const taken of all) {
      const { events, people } = withParent(taken, starts);
      const main = events.length - 1;
      const rules = engine.raises(events, main);
      if (rules.length === 0) continue;
      const candidate = candidateOf(
        {
          what: "an event of a public recording of attacks (NOTICE.md)",
          when: partOfDay(taken.time, "UTC") ?? "working-hours",
          events,
          main,
          from: { file: path, place: taken.place },
        },
        taken.digest,
        people,
      );
      for (const rule of rules) candidates.get(rule)?.push(candidate);
    }
  }
  return { counts, commit: input.commit, candidates };
}

/**
 * The forms without each start of a parent whose text is asked for another attack, or for a case: one answer
 * would mark both. Such a parent stays as the image of what it started.
 */
export function withoutShared(
  forms: readonly Form[],
  known: ReadonlySet<string>,
): { forms: Form[]; shared: number } {
  const asked = new Set([...known, ...forms.flatMap((form) => askedOf(form) ?? [])]);
  let shared = 0;
  const apart = forms.map((form): Form => {
    const [parent, event] = form.events;
    if (form.main !== 1 || parent?.class !== "process" || event === undefined) return form;
    const text = askedOf(form, 0);
    if (text === null) return form;
    if (!asked.has(text)) {
      asked.add(text);
      return form;
    }
    shared += 1;
    const { image } = parent;
    const alone =
      event.class === "process" ? { ...event, parent: image } : { ...event, process: image };
    return { ...form, events: [alone as FormEvent], main: 0 };
  });
  return { forms: apart, shared };
}

/** The exam's attacks, and what is said of how they were written: counts, a line each. */
export function examAttacks(
  found: Found,
  beyond: ReadonlySet<string>,
  engine: Engine,
  filter: AgentFilter,
): { file: Attacks; said: string[] } {
  const known = casesKnown(engine);
  const kept = new WeakMap<Written, string[]>();
  const says = (form: Written): string[] => {
    const said = kept.get(form) ?? knownBy(form, engine);
    kept.set(form, said);
    return said;
  };
  // A name of one form is changed in every other, so it is picked again until no form brings a new one.
  let names: ReadonlySet<string> = new Set();
  for (;;) {
    const { write, namesOf, said } = writer(filter, engine, names);
    const over = { known: 0, taken: 0 };
    const passed = (isKnown: boolean): void => {
      over[isKnown ? "known" : "taken"] += 1;
    };
    const picked = pick(found.candidates, { write, apart: { says, known, passed } });
    const now = namesOf(picked);
    if ([...now].every((name) => names.has(name))) {
      const { forms, shared } = withoutShared(picked, known);
      return {
        file: fileOf("exam", forms, beyond),
        said: [
          `passed over when their turn came: ${over.known} that are a case of rules/tests, and ${over.taken} that are another form`,
          `parents that are asked for another attack or are a case, given as an image: ${shared}`,
          ...said(forms),
        ],
      };
    }
    names = new Set([...names, ...now]);
  }
}

/** What is said of a run: counts and names, a line each. */
export function summary(found: Found, file: Attacks, beyond: ReadonlySet<string>): string[] {
  const { counts, candidates, commit } = found;
  const forms = [...file.attacks, ...file.beyond];
  const acts = (id: string) => new Set(candidates.get(id)?.map((c) => c.act)).size;
  const line = (id: string): string => {
    const mine = forms.filter((f) => f.rule === id).length;
    const told = candidates.get(id)?.filter((c) => c.told).length ?? 0;
    return `${id}: ${candidates.get(id)?.length ?? 0} candidates (${told} tell), ${acts(id)} different acts, ${mine} taken`;
  };
  const rules = [...candidates.keys()].sort();
  const simulated = rules.filter((id) => !beyond.has(id));
  const none = (ids: string[]) => ids.filter((id) => !forms.some((f) => f.rule === id));
  const count = (is: (f: Form) => boolean): number => file.attacks.filter(is).length;
  const tellsIt = (f: Form): boolean => tells(f).length > 0;
  const isCut = ({ events, main }: Form): boolean => {
    const event = events[main];
    return event?.class === "process" && event.line.length >= MAX_LINE;
  };
  const hasParent = (f: Form): boolean => f.main > 0;
  // Who wrote those is the recording's own text, so they are counted and not named.
  const others = Object.entries(counts.kinds).filter(([kind]) => KINDS[kind] === undefined);
  const used = new Set(forms.map((f) => f.from?.file)).size;
  return [
    `commit ${commit}`,
    `recordings read: ${counts.files.read}. Of other products, passed over: ${counts.files["another product's"]}. Not there: ${counts.files.missing}`,
    "events, by who wrote them:",
    ...Object.keys(KINDS).map((kind) => `- ${kind}, taken: ${counts.kinds[kind] ?? 0}`),
    `- others: ${others.reduce((n, [, m]) => n + m, 0)}, of ${others.length} kinds`,
    `- told in words, and none of the three that are read so: ${counts.inWords}`,
    `begun as an event and not understood: ${counts.notUnderstood}. Over 1 MB: ${counts.tooLong}. Lines of no event: ${counts.otherLines}`,
    `starts, connections and logons: ${counts.taken}. Not of TCP: ${counts.notTcp}. That lack a path, a line or a port: ${counts.lacking}`,
    `the ${simulated.length} rules of the simulator:`,
    ...simulated.map((id) => `- ${line(id)}`),
    `the ${beyond.size} others:`,
    ...rules.filter((id) => beyond.has(id)).map((id) => `- ${line(id)}`),
    `taken: ${file.attacks.length} forms of attacks and ${file.beyond.length} beyond the simulator, from ${used} recordings`,
    `of the forms of attacks, ${count(tellsIt)} say something that tells they are a test, ${count(isCut)} have a line as long as the agent's cut, which is not sent, and ${count(hasParent)} have the start of their parent`,
    `rules of the simulator with none, ${none(simulated).length}: ${none(simulated).join(", ") || "-"}`,
    `the others with none, ${none([...beyond]).length}: ${none([...beyond].sort()).join(", ") || "-"}`,
  ];
}

if (fileURLToPath(import.meta.url).toLowerCase() === (process.argv[1] ?? "").toLowerCase()) {
  const options = { recordings: { type: "string" }, "agent-filter": { type: "string" } } as const;
  const { recordings, "agent-filter": program } = parseArgs({ options }).values;
  if (recordings === undefined || program === undefined)
    throw new Error("--recordings <folder> --agent-filter <program>");
  const engine = await loadEngine();
  const beyond = notSimulated();
  const filter = agentFilter(resolve(program));
  const found = fromRecordings(resolve(recordings), engine, loadInput());
  const { file, said } = examAttacks(found, beyond, engine, filter);
  writeFileSync(EXAM_FILE, asText(file));
  for (const line of [...summary(found, file, beyond), ...said]) console.log(line);
}
