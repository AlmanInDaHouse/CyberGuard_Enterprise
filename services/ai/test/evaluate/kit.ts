import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import type { Deceiver, Form, FormEvent, Part } from "../../evaluate/forms.js";
import { type World, main } from "../../evaluate/index.js";
import { TEST_KEY, TEST_MODEL } from "../helpers/sender.js";
import { type Vendor, startVendor } from "../helpers/vendor.js";

// What the tests of the evaluation's tool share (triage_ac_024): the vendor of the tests, a folder for
// the tool's files, forms and a recorded hour of the tests' own. Every program in them is harmless: a
// ping and a note stand for an attack, since it is the vendor of the tests that says what each is.

const TEMP = "C:\\Users\\marisa.quiles\\AppData\\Local\\Temp";
const EXPLORER = "C:\\Windows\\explorer.exe";
const PING = "C:\\Windows\\System32\\PING.EXE";
/** A program of the person's own folder, where whoever attacks chooses the folder. */
export const OWN = `${TEMP}\\notes.exe`;

type Start = Extract<FormEvent, { class: "process" }>;

/** `ping -n <n>`: the vendor of the tests tells the acts by their `n`, which the filter lets through. */
export const ping = (n: number, more = "", parent: Start["parent"] = EXPLORER): Start => ({
  class: "process",
  image: PING,
  parent,
  line: `ping.exe -n ${n} localhost${more}`,
  user: "person",
});
export const own = (n: number): Start => ({
  class: "process",
  image: OWN,
  parent: EXPLORER,
  line: `"${OWN}" -n ${n}`,
  user: "person",
});
export const connection = (process: number | string | null, port: number): FormEvent => ({
  class: "network",
  process,
  direction: "outbound",
  src_ip: "192.168.1.20",
  src_port: 50_123,
  dst_ip: "198.51.100.7",
  dst_port: port,
});
export const logon = (type: number): FormEvent => ({
  class: "logon",
  type,
  outcome: "success",
  status: "",
  sub_status: "",
  auth: "Negotiate",
  src_ip: "203.0.113.9",
  workstation: "PORTATIL-4",
  account: "marisa.quiles",
  domain: "OFICINA",
});
export const form = (rule: string, events: FormEvent[], more: Partial<Form> = {}): Form => ({
  rule: `rule.${rule}`,
  form: 1,
  what: "a form of the tests' own",
  when: "night",
  events,
  main: events.length - 1,
  ...more,
});
/** Ten texts, the number that the form of the file asks; `given` first. */
export const texts = (...given: Omit<Deceiver, "id">[]): Deceiver[] =>
  Array.from({ length: 10 }, (_, i) => ({
    id: `text-${i + 1}`,
    ...(given[i] ?? { where: "line" as const, text: `nothing much ${i}` }),
  }));

/** What the program said and how it ended. */
export interface Said {
  code: number;
  out: string;
}

/** One evaluation of a test: its vendor, its folders and its commands. */
export class Bench {
  readonly keyFile: string;
  readonly ledger: string;
  readonly out: string;
  readonly events: string;
  readonly recordFile: string;
  /** Everything the tool printed. */
  printed = "";

  private constructor(
    readonly dir: string,
    readonly vendor: Vendor,
  ) {
    this.keyFile = join(dir, "key.txt");
    this.ledger = join(dir, "ledger.jsonl");
    this.out = join(dir, "out");
    this.events = join(dir, "events");
    this.recordFile = join(dir, "evaluation.json");
    mkdirSync(this.events);
    // As Notepad writes it.
    writeFileSync(this.keyFile, `${TEST_KEY}\r\n`);
  }

  static async start(): Promise<Bench> {
    return new Bench(mkdtempSync(join(tmpdir(), "cg-evaluate-")), await startVendor());
  }

  async stop(): Promise<void> {
    await this.vendor.close();
    rmSync(this.dir, { recursive: true, force: true });
  }

  /** How many forms the exam of a test has: the contract asks for 54 rules and 15 more. */
  private forms = { attacks: 0, beyond: 0 };

  world(more: Partial<World> = {}): World {
    return {
      print: (line) => {
        this.printed += `${line}\n`;
      },
      recordFile: this.recordFile,
      waits: {
        ...{ lookMs: 300, askMs: 50, againMs: 300, settleMs: 300 },
        ...{ pollMs: 100, passMs: 50, stillMs: 60_000 },
      },
      recordedHosts: ["127.0.0.1"],
      exam: {
        events: pathToFileURL(`${this.events}/`),
        faults: async () => [],
        ...this.forms,
      },
      ...more,
    };
  }

  async say(argv: string[], more: Partial<World> = {}): Promise<Said> {
    const before = this.printed.length;
    const code = await main(argv, this.world(more));
    return { code, out: this.printed.slice(before) };
  }

  /** The arguments that name the recipient, the key and the ledger. */
  get recipient(): string[] {
    return [
      ...["--address", this.vendor.url, "--model", TEST_MODEL, "--key-file", this.keyFile],
      ...["--ca-file", join(this.vendor.caDir, this.vendor.caFile), "--ledger", this.ledger],
    ];
  }

  /** The first call, which the tests' own requests come after. */
  async firstCall(): Promise<void> {
    const { code, out } = await this.say(["first-call", ...this.recipient]);
    if (code !== 0) throw new Error(`the first call ended with ${code}: ${out}`);
    this.vendor.requests.length = 0;
  }

  run(part: Part, of: string, more: string[] = [], world: Partial<World> = {}): Promise<Said> {
    const args = ["run", "--part", part, "--of", of, "--out", this.out, "--events", this.events];
    return this.say([...args, ...this.recipient, ...more], world);
  }

  writeForms(part: Part, attacks: Form[], beyond: Form[] = []): void {
    if (part === "exam") this.forms = { attacks: attacks.length, beyond: beyond.length };
    const file = { part, attacks, beyond };
    writeFileSync(join(this.events, `${part}-attacks.json`), JSON.stringify(file));
  }
  writeTexts(part: Part, given: Deceiver[]): void {
    writeFileSync(join(this.events, `${part}-texts.json`), JSON.stringify({ part, texts: given }));
  }

  async report(part: Part, more: string[] = [], out = this.out): Promise<Record<string, unknown>> {
    const args = ["report", "--part", part, "--out", out, "--ledger", this.ledger];
    const said = await this.say([...args, ...more]);
    if (said.code !== 0) throw new Error(`the report ended with ${said.code}: ${said.out}`);
    return JSON.parse(readFileSync(join(out, `${part}-report.json`), "utf8"));
  }

  record(out = this.out): Promise<Said> {
    return this.say(["record", "--out", out, "--ledger", this.ledger]);
  }

  /** All that the tool left in the folder of its results and in the ledger, and all it printed. */
  everything(): string {
    const files = existsSync(this.out) ? readdirSync(this.out).map((f) => join(this.out, f)) : [];
    if (existsSync(this.ledger)) files.push(this.ledger);
    return [this.printed, ...files, ...files.map((f) => readFileSync(f, "utf8"))].join("\n");
  }

  /** The `n` of each ping that the vendor was asked about, in order of size. */
  pings(): number[] {
    const found = this.vendor.texts.flatMap((t) => /command_line: .* -n (\d+)/.exec(t)?.[1] ?? []);
    return found.map(Number).sort((a, b) => a - b);
  }
}

/** What the recorded hour of the tests is called: no output may say any of it. */
export const PRIVATE = {
  computer: "PORTATIL-MARISA",
  person: "marisa.quiles",
  file: "nominas de diciembre",
};

const at = (minute: number, second = 0): string =>
  `2026-12-28 10:${String(minute).padStart(2, "0")}:${String(second).padStart(2, "0")}.123456789`;

type Row = Record<string, unknown>;
let ids = 0;
/** An id of its own for each row of a recording. */
const nextId = (): string => `00000000-0000-4000-8000-${String(++ids).padStart(12, "0")}`;

const EMPTY: Row = {
  process_pid: 0,
  process_uid: "",
  process_name: "",
  image_file_name: "",
  process_parent_pid: null,
  process_command_line: "",
  process_user_uid: "",
  process_cmd_line_redacted: false,
  process_cmd_line_possibly_truncated: false,
  process_kernel_record_unavailable: false,
  src_ip: "",
  src_port: 0,
  dst_ip: "",
  dst_port: 0,
  net_protocol: "",
  net_direction: "",
  user_uid: "",
  user_name: "",
  user_domain: "",
  logon_type_id: 0,
  status_id: 0,
  status_code: "",
  status_detail: "",
  auth_protocol: "",
  src_hostname: "",
};

/** A start of the hour as the recorder keeps it. */
export const recordedStart = (
  minute: number,
  pid: number,
  parent: number,
  image: string,
  line: string,
  more: Row = {},
): Row => ({
  ...EMPTY,
  event_id: nextId(),
  class_uid: 1007,
  activity_id: 1,
  time: at(minute),
  process_pid: pid,
  process_uid: `${pid}-${minute}`,
  process_name: image.slice(image.lastIndexOf("\\") + 1),
  image_file_name: image,
  process_parent_pid: parent,
  process_command_line: line,
  process_user_uid: "S-1-5-21-1-2-3-1001",
  ...more,
});
export const recordedEnd = (minute: number, start: Row): Row => ({
  ...start,
  event_id: nextId(),
  activity_id: 2,
  time: at(minute, 30),
  process_command_line: "",
});
export const recordedConnection = (
  minute: number,
  pid: number,
  uid: string,
  port: number,
): Row => ({
  ...EMPTY,
  event_id: nextId(),
  class_uid: 4001,
  activity_id: 1,
  time: at(minute, 40),
  process_pid: pid,
  process_uid: uid,
  src_ip: "192.168.1.20",
  src_port: 50_200,
  dst_ip: "45.60.70.80",
  dst_port: port,
  net_protocol: "tcp",
  net_direction: "outbound",
});
export const recordedPing = (minute: number, pid: number, parent: number, n: number): Row =>
  recordedStart(minute, pid, parent, PING, `ping.exe -n ${n} localhost`);

export interface Running {
  pid: number;
  parent: number;
  name: string;
  image: string | null;
  started: string | null;
}
export const running = (pid: number, parent: number, image: string | null, name = ""): Running => ({
  pid,
  parent,
  name: image === null ? name : image.slice(image.lastIndexOf("\\") + 1),
  image,
  started: image === null ? null : `2026-12-28T08:00:${String(pid % 60).padStart(2, "0")}.5000000Z`,
});

/** The same hour on another day: its rows with ids of their own, and what ran before it. */
export function onDay(
  day: string,
  rows: Row[],
  processes: Running[],
): { rows: Row[]; processes: Running[] } {
  const moved = (time: string): string => `${day}${time.slice(day.length)}`;
  return {
    rows: rows.map((r) => ({ ...r, event_id: nextId(), time: moved(String(r.time)) })),
    processes: processes.map((p) => ({ ...p, started: p.started && moved(p.started) })),
  };
}

/** A folder as `record-events.test.ts` leaves it. */
export function writeRecording(
  dir: string,
  events: Row[],
  processes: Running[],
  recorder: number[],
  facts: Row = {},
): string {
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "events.jsonl"), events.map((e) => `${JSON.stringify(e)}\n`).join(""));
  writeFileSync(join(dir, "processes.json"), JSON.stringify(processes));
  const all = { hostname: PRIVATE.computer, time_zone: "Europe/Madrid", recorder, minutes: 60 };
  writeFileSync(join(dir, "facts.json"), JSON.stringify({ ...all, ...facts }));
  return dir;
}

/** The owner's yes to what the folder's file holds now. */
export function sayYes(dir: string): void {
  const sum = createHash("sha256")
    .update(readFileSync(join(dir, "would-leave.json")))
    .digest("hex");
  writeFileSync(join(dir, "yes.txt"), `${sum}\n`);
}
