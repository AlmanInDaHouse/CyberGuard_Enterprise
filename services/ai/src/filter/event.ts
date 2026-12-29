/**
 * Each class of event, field by field, in the order of SPEC-038 §Data contracts §2: what is written of
 * it, and what of it the act counts (§5).
 */
import { isIP } from "node:net";
import { OTHER } from "../closed/language.js";
import { WORDS } from "../words/index.js";
import { type Told, original } from "./act.js";
import { addressKind, groupOf, isSid, sidKind } from "./addresses.js";
import { describe } from "./characters.js";
import type { AiEvent, EventClass } from "./index.js";
import type { LineOptions } from "./line.js";
import { MAX_DECODED, MAX_OTHER, NotSent } from "./not-sent.js";
import { type OwnNames, ownNames, told } from "./own-names.js";
import { readAddress, readLine } from "./read.js";
import { EventState } from "./state.js";
import { T, find } from "./words.js";
import { MAX_DIGITS, Written } from "./write.js";

type Make = (e: EventState) => string;

/** The event while it is read: the lines to write, each made at the end and in its order. */
class Reading {
  readonly own: OwnNames;
  readonly e: EventState;
  /** The act's own numbers. */
  readonly act: EventState;
  private readonly lines: (() => string | null)[] = [];
  private readonly texts: Written[] = [];
  private portDigits = 0;

  constructor(readonly event: AiEvent) {
    this.own = ownNames(event);
    this.e = new EventState(this.own);
    this.act = new EventState(this.own);
  }

  /** A value of a fixed set. */
  put(field: string, value: string): void {
    this.lines.push(() => `${field}: ${value}`);
  }

  /** A field that is one placeholder. */
  hole(field: string, value: string, make: Make): void {
    if (value.length > MAX_OTHER) throw new NotSent("too_long");
    this.lines.push(() => {
      const placeholder = make(this.e);
      this.e.map.push({ field, placeholder, original: value });
      return `${field}: ${placeholder}`;
    });
  }

  /** A text of the event's; returns what of it the act counts. `empty` is written when it shows nothing. */
  read(field: string, value: string, options: LineOptions = {}, empty?: string): string {
    const r = readLine(this.e, value, options);
    const written = new Written(r);
    this.texts.push(written);
    this.lines.push(() => {
      const text = written.text(field) || empty;
      return text === undefined ? null : `${field}: ${text}`;
    });
    return original(r, this.act);
  }

  /** A path, or `unknown`: the fields that every process has. */
  path(field: string, value: string | null): string | null {
    if (value !== null) return this.read(field, value, { whole: true }, "unknown");
    this.put(field, "unknown");
    return null;
  }

  /** The event's own computer, by its whole name and by the first part of it. */
  computer(): void {
    const name = told(this.event.computer);
    if (name === null) return;
    for (const e of [this.e, this.act]) {
      e.numbered("host", name);
      if (name.includes(".")) e.alias("host", name, name.split(".")[0] as string);
    }
    this.hole("computer", name, (e) => e.numbered("host", name));
  }

  /** An address: the act counts its kind. What no program reads as one is kept as it is. */
  address(field: string, value: unknown): Told {
    const ip = told(value);
    if (ip === null || ip === "-") return null;
    const make = isIP(ip) === 0 ? null : readAddress(this.e, ip);
    this.hole(field, ip, make ?? ((e) => e.numbered("address", ip, " unspecified")));
    return make === null ? ip : ["kind", addressKind(ip)];
  }

  sid(field: string, value: unknown): Told {
    const sid = told(value);
    if (sid === null || sid === "-") return null;
    const kind = isSid(sid) ? sidKind(sid, this.own) : null;
    this.act.numbered("sid", sid, ` ${kind ?? "other"}`);
    this.hole(field, sid, (e) => e.numbered("sid", sid, ` ${kind ?? "other"}`));
    return kind === null || groupOf(sid) !== null ? sid : ["kind", kind];
  }

  /** A port: its number when it may be told, else a word that says why it is not (§2, *Ports*). */
  port(field: string, value: unknown, answers: boolean): number | null {
    if (value === undefined || value === null) return null;
    if (typeof value !== "number" || !Number.isInteger(value) || value < 0 || value > 65535)
      throw new Error("a port that is none");
    const typed = String(value);
    const passes = typed.length <= 3 || T.number.has(typed);
    if (passes && typed.length <= 3) this.portDigits += typed.length;
    this.put(field, passes ? typed : answers && value < 49152 ? "unlisted" : "dynamic");
    return answers || passes ? value : null;
  }

  flags(): string[] {
    return [...this.e.flags].sort();
  }

  /** The text without the two facts, and the event's map. */
  text(): string {
    const digits = this.texts.reduce((n, t) => n + t.shortDigits(), this.portDigits);
    for (const t of this.texts) t.settle(digits > MAX_DIGITS);
    const lines = this.lines.map((make) => make()).filter((x) => x !== null);
    const flags = this.flags();
    if (flags.length > 0) lines.push(`flags: ${flags.join(", ")}`);
    return lines.join("\n");
  }
}

const baseName = (path: string): string =>
  path.slice(Math.max(path.lastIndexOf("\\"), path.lastIndexOf("/")) + 1);

function readProcess(r: Reading): Told[] {
  const { event, e } = r;
  if (event.process_cmd_line_possibly_truncated === true) throw new NotSent("cut");
  if (event.process_kernel_record_unavailable === true) throw new NotSent("unavailable");
  r.computer();
  const user = r.sid("user", event.process_user_uid);
  const image = told(event.image_file_name);
  const imageTold = r.path("image", image);
  const name = told(event.process_name);
  const inImage = name !== null && image !== null && sameName(baseName(image), name);
  const nameTold =
    name === null || inImage ? inImage : ["name", r.read("name", name, { whole: true })];
  const parentTold = r.path("parent_image", told(event.parent_image));
  const line = told(event.process_command_line);
  const lineTold = line === null ? null : r.read("command_line", line, { decode: true, image });
  // The scripts are in the line: the act counts them there.
  if (e.decoded.length > MAX_DECODED) throw new NotSent("too_long");
  for (const script of [...e.decoded]) r.read("decoded", script, { tools: ["powershell"] });
  if (event.process_cmd_line_redacted === true) e.flags.add("command_line_redacted");
  return [imageTold, nameTold, parentTold, lineTold, user, r.flags()];
}
const sameName = (a: string, b: string): boolean => a.toLowerCase() === b.toLowerCase();

/** The value of a set, without its case, or `undefined`. */
const inSet = (set: readonly string[], value: string | null): string | undefined =>
  value === null ? undefined : set.find((x) => sameName(x, value));

function readConnection(r: Reading): Told[] {
  const { event } = r;
  r.computer();
  const image = r.path("image", told(event.image_file_name));
  /** A value outside the set reads `other`, and the act keeps it as it is. */
  const word = (field: "direction" | "protocol", value: string | null): string | null => {
    if (value === null) return null;
    const known = inSet(WORDS.schema[field], value);
    r.put(field, known ?? OTHER);
    return known ?? value;
  };
  const direction = word("direction", told(event.net_direction));
  const protocol = word("protocol", told(event.net_protocol));
  // The source opened the connection and the destination answers, whichever its direction (ADR-0018 §4).
  const source = r.address("source", event.src_ip);
  const sourcePort = r.port("source_port", event.src_port, false);
  const destination = r.address("destination", event.dst_ip);
  const destinationPort = r.port("destination_port", event.dst_port, true);
  return [image, direction, protocol, source, destination, destinationPort, sourcePort];
}

const integer = (value: unknown): number | null => {
  if (value === undefined || value === null) return null;
  if (typeof value !== "number" || !Number.isInteger(value))
    throw new Error("a number of the event is none");
  return value;
};

function readLogon(r: Reading): Told[] {
  const { event } = r;
  r.computer();
  const source = r.address("source", event.src_ip);
  const type = integer(event.logon_type_id);
  if (type !== null)
    r.put("logon_type", WORDS.schema.logon_type.find((x) => x.startsWith(`${type} `)) ?? OTHER);
  const status = integer(event.status_id);
  r.put("outcome", status === 1 ? "success" : status === 2 ? "failure" : "unknown");
  /** A value of the list's, or what an unknown one is made of. */
  const orText = (
    field: string,
    value: string | null,
    known: string | undefined,
  ): string | null => {
    if (known !== undefined) r.put(field, known);
    else if (value !== null) r.hole(field, value, () => describe(value));
    return known ?? value;
  };
  const code = (field: string, value: string | null): string | null =>
    orText(field, value, value === null ? undefined : find("code", value));
  const first = code("status", told(event.status_code));
  const second = code("sub_status", told(event.status_detail));
  const auth = told(event.auth_protocol);
  const authTold = orText("auth", auth, auth === "-" ? "none" : inSet(WORDS.schema.auth, auth));
  const from = told(event.src_hostname);
  const names = from !== null && from !== "-";
  if (names)
    r.hole(
      "workstation",
      from,
      (isIP(from) === 0 ? null : readAddress(r.e, from)) ?? ((e) => e.numbered("host", from)),
    );
  const user = told(event.user_name);
  if (user !== null && user !== "-") r.hole("account", user, (e) => e.numbered("user", user));
  const account = r.sid("account_id", event.user_uid);
  return [type, status, first, second, authTold, source, names, account];
}

const READERS: Readonly<Record<EventClass, (r: Reading) => Told[]>> = {
  process: readProcess,
  network: readConnection,
  logon: readLogon,
};

export interface ReadText {
  /** What the act counts. */
  values: Told[];
  /** The text after `part_of_day`. */
  body: string;
  map: EventState["map"];
}

export function readFields(cls: EventClass, event: AiEvent): ReadText {
  const r = new Reading(event);
  const values = READERS[cls](r);
  return { values, body: r.text(), map: r.e.map };
}
