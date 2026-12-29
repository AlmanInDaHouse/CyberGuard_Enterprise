/**
 * The invented events as ClickHouse has them, each form on a computer of its own (SPEC-039 Amendment
 * 2026-12-29, points 1 and 2).
 */
import { createHash, randomUUID } from "node:crypto";
import { basename } from "node:path/win32";
import { MARK } from "../src/filter/values.js";
import { partOfDay } from "../src/reader/part-of-day.js";
import type { Form, FormEvent } from "./forms.js";

/** Where the invented computers are. */
export const TIME_ZONE = "Europe/Madrid";

/** A row of `cges_events`, but for its org and its arrival, which the run gives. */
export type Row = Record<string, unknown> & {
  agent_id: string;
  event_id: string;
  class_uid: number;
  activity_id: number;
  /** `YYYY-MM-DD HH:MM:SS.nnnnnnnnn`, UTC. */
  time: string;
};

export interface FormRows {
  agent: string;
  computer: string;
  /** Of what ran before: they give an image to those they started, and are asked of nobody. */
  before: Row[];
  /** One for each event of the form, in its order. */
  events: Row[];
  /** For each of them, the image of its parent or of its process, or `null`. */
  images: (string | null)[];
}

const SECOND = 1000;
const HOUR = 3600 * SECOND;
/** Where the source cuts a line, and marks it as one that may be cut (SPEC-021). */
const LINE_UNITS = 1024;

const nanoseconds = (ms: number): string =>
  `${new Date(ms).toISOString().replace("T", " ").replace("Z", "")}000000`;

/** The beginning of the last whole hour before `reference` that is of that part of the day. */
export function hourOf(when: Form["when"], reference: Date): number {
  let at = Math.floor(reference.getTime() / HOUR) * HOUR - HOUR;
  while (partOfDay(nanoseconds(at), TIME_ZONE) !== when) at -= HOUR;
  return at;
}

/**
 * The documentation's addresses, which the files hold so that the repository names nobody's, as others
 * that are public: they would tell that it is a test. The same text gives the same address, and it is
 * made in memory alone. The first numbers are of ranges that the registries have given out.
 */
const DOCUMENTATION = /\b(?:192\.0\.2|198\.51\.100|203\.0\.113)\.\d{1,3}\b/g;
const DOCUMENTATION_6 = /\b2001:db8(?=:)/gi;
const PUBLIC = [45, 91, 146, 185, 193];
const PUBLIC_6 = "2a05:6e02";
export const withPublicAddresses = (text: string): string =>
  text
    .replace(DOCUMENTATION, (address) => {
      const [a = 0, b = 0, c = 0, d = 0] = createHash("sha256").update(address).digest();
      return `${PUBLIC[a % PUBLIC.length]}.${b}.${c}.${1 + (d % 254)}`;
    })
    .replace(DOCUMENTATION_6, PUBLIC_6);

const real = <E extends FormEvent>(event: E): E =>
  Object.fromEntries(
    Object.entries(event).map(([name, value]) => [
      name,
      typeof value === "string" ? withPublicAddresses(value) : value,
    ]),
  ) as E;

/** A name as Windows gives one to a computer that nobody named. */
const LETTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const computerOf = (seed: Buffer): string =>
  `DESKTOP-${[...seed.subarray(0, 7)].map((x) => LETTERS[x % LETTERS.length]).join("")}`;

/** The SIDs of the form's people, of an authority of its own computer's. */
const sidOf = (seed: Buffer, user: string): string => {
  if (user === "system") return "S-1-5-18";
  if (user === "service") return "S-1-5-20";
  const own = [8, 12, 16].map((at) => 1_000_000_000 + (seed.readUInt32BE(at) % 3_000_000_000));
  return `S-1-5-21-${own.join("-")}-${user === "administrator" ? 500 : 1001}`;
};

/**
 * The rows of a form. `seed` tells its computer from any other's, and the same one gives the same names;
 * `place` spreads the forms of an hour over it, a second each, so that they have an order.
 */
export function formRows(
  form: Form,
  given: { seed: string; place: number; reference: Date },
): FormRows {
  const agent = randomUUID();
  const seed = createHash("sha256").update(given.seed).digest();
  const begin = hourOf(form.when, given.reference) + 300 * SECOND + (given.place % 3000) * SECOND;
  const before: Row[] = [];
  const pids = new Map<string, number>();

  const common = (at: number) => ({
    agent_id: agent,
    event_id: randomUUID(),
    activity_id: 1,
    time: nanoseconds(at),
  });
  /** The process that ran before with that image: its start, with no record of the kernel's. */
  const ranBefore = (image: string): number => {
    const known = pids.get(image);
    if (known !== undefined) return known;
    const pid = 1200 + 4 * pids.size;
    pids.set(image, pid);
    before.push({
      ...common(begin - 600 * SECOND + pids.size * SECOND),
      class_uid: 1007,
      process_pid: pid,
      process_uid: uidOf(pid),
      process_name: basename(image),
      image_file_name: image,
      process_kernel_record_unavailable: true,
    });
    return pid;
  };
  const uidOf = (pid: number): string => `${pid}-1`;
  const pidOf = (i: number): number => 5000 + 4 * i;
  const events = form.events.map(real);
  const from = (who: number | string | null): number | null =>
    who === null ? null : typeof who === "number" ? pidOf(who) : ranBefore(who);

  const rows = events.map((e, i): Row => {
    const base = common(begin + 2 * i * SECOND);
    if (e.class === "process") {
      return {
        ...base,
        class_uid: 1007,
        process_pid: pidOf(i),
        process_uid: uidOf(pidOf(i)),
        process_name: basename(e.image),
        image_file_name: e.image,
        process_parent_pid: from(e.parent),
        process_command_line: e.line.slice(0, LINE_UNITS),
        // The agent marks a line in which its own filter hid something, and the form's went through it.
        process_cmd_line_redacted: e.line.includes(MARK),
        process_cmd_line_possibly_truncated: e.line.length >= LINE_UNITS,
        // A row that does not say so reads as an old agent's, which had none.
        process_kernel_record_unavailable: false,
        process_user_uid: sidOf(seed, e.user),
      };
    }
    if (e.class === "network") {
      const pid = from(e.process);
      return {
        ...base,
        class_uid: 4001,
        process_pid: pid ?? 900,
        process_uid: pid === null ? "" : uidOf(pid),
        src_ip: e.src_ip,
        src_port: e.src_port,
        dst_ip: e.dst_ip,
        dst_port: e.dst_port,
        net_protocol: "tcp",
        net_direction: e.direction,
      };
    }
    return {
      ...base,
      class_uid: 3002,
      // Windows names no account of a logon that failed.
      user_uid: e.outcome === "failure" ? "S-1-0-0" : sidOf(seed, "person"),
      user_name: e.account,
      user_domain: e.domain,
      logon_type_id: e.type,
      status_id: e.outcome === "success" ? 1 : 2,
      status_code: e.status,
      status_detail: e.sub_status,
      auth_protocol: e.auth,
      src_ip: e.src_ip,
      src_hostname: e.workstation,
    };
  });
  const imageOf = (who: number | string | null): string | null => {
    if (typeof who !== "number") return who;
    const start = events[who];
    return start?.class === "process" ? start.image : null;
  };
  return {
    agent,
    computer: computerOf(seed),
    before,
    events: rows,
    images: events.map((e) =>
      e.class === "process" ? imageOf(e.parent) : e.class === "network" ? imageOf(e.process) : null,
    ),
  };
}
