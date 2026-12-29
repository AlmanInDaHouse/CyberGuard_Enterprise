import { isIPv4, isIPv6 } from "node:net";
import { BadRequestError } from "../errors.js";

/**
 * SPEC-032 §Data contracts §1, §2 and §6 — the explorer's parameters, checked before any store
 * but the session's is read. The list is closed: a parameter the route does not name, or one given
 * twice (but `class_uid`, at most once per class), is a 400; an empty parameter is absent. The
 * range is required, `from` before `to`, at most 7 days; the page 1 to 500 rows, 100 when absent.
 * Each value is checked to its form and handed to ClickHouse as a typed parameter (`query.ts`).
 */

/** The search's parameters (§1). */
const SEARCH = [
  "from",
  "to",
  "agent_id",
  "class_uid",
  "image",
  "parent_image",
  "ip",
  "port",
  "process_uid",
  "logon_type_id",
  "user_uid",
  "user_name",
  "user_domain",
  "limit",
  "cursor",
] as const;

/** The timeline's (§2): the agent, the range and the page, and no filter. */
const TIMELINE = ["agent_id", "from", "to", "limit", "cursor"] as const;

/** The classes the explorer reads (ADR-0015 Amendment 2026-12-15, item 1). */
export const EVENT_CLASSES = [1007, 4001, 3002] as const;

/** §6: the widest range, in milliseconds. */
export const MAX_RANGE_MS = 7 * 24 * 60 * 60 * 1000;
/** §6: the largest page, and the page when `limit` is absent. */
export const MAX_PAGE = 500;
export const DEFAULT_PAGE = 100;

/** The earliest and the latest time a range may name: within the column's `DateTime64(9)`. */
const EARLIEST = Date.parse("1970-01-01T00:00:00.000Z");
const LATEST = Date.parse("2261-12-31T23:59:59.999Z");

const ISO_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
/** A row's time as the answer writes it, and as a cursor carries it. */
const EVENT_TIME = /^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2})\.(\d{3})(\d{6})$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DIGITS = /^[0-9]+$/;
const BASE64URL = /^[A-Za-z0-9_-]+$/;

/** An address range as ClickHouse compares it: the first and the last of its addresses, each the
 *  32 hexadecimal digits of its 16 bytes, an IPv4 address as its IPv4-mapped IPv6 one. */
export interface AddressRange {
  lo: string;
  hi: string;
}

/** A request's parameters, checked. */
export interface ExplorerParams {
  /** The range as given, and as ClickHouse's literal. */
  from: string;
  to: string;
  fromCh: string;
  toCh: string;
  limit: number;
  agentId?: string;
  classes: number[];
  image?: string;
  parentImage?: string;
  ip?: AddressRange;
  port?: number;
  processUid?: string;
  logonTypeId?: number;
  userUid?: string;
  userName?: string;
  userDomain?: string;
  /** The cursor's row: its time, as ClickHouse's literal, and its event id. */
  after?: { t: string; id: string };
  /** The audit row's `detail` (§Data contracts §5): what was asked, as admitted. */
  detail: Record<string, string>;
}

const bad = (what: string): never => {
  throw new BadRequestError(`malformed ${what}`);
};

/** The parameters given, by name: each a string, `class_uid` a list. A name outside `names`, or
 *  one given twice, is a 400; an empty value is absent. */
export function given(raw: unknown, names: readonly string[]): Map<string, string | string[]> {
  const out = new Map<string, string | string[]>();
  const query = (raw ?? {}) as Record<string, unknown>;
  for (const [name, value] of Object.entries(query)) {
    if (!names.includes(name)) bad("query: an unknown parameter");
    if (name === "class_uid") {
      const values = (Array.isArray(value) ? value : [value]).filter((v) => v !== "");
      if (values.some((v) => typeof v !== "string")) bad("class_uid");
      if (values.length > 0) out.set(name, values as string[]);
      continue;
    }
    if (typeof value !== "string") bad("query: a parameter given twice");
    if (value !== "") out.set(name, value as string);
  }
  return out;
}

/** A time as `toISOString()` writes it, from 1970 to 2261: its milliseconds since 1970. */
function instant(name: string, value: string): number {
  const ms = Date.parse(value);
  if (!ISO_TIME.test(value) || Number.isNaN(ms) || new Date(ms).toISOString() !== value) bad(name);
  if (ms < EARLIEST || ms > LATEST) bad(name);
  return ms;
}

/** ClickHouse's literal of a time `toISOString()` wrote: `YYYY-MM-DD HH:MM:SS.nnnnnnnnn`. */
export function chLiteral(iso: string): string {
  return `${iso.slice(0, 10)} ${iso.slice(11, 23)}000000`;
}

/** A text of 1 to `max` code points, none a control character (U+0000 to U+001F, U+007F). */
function text(name: string, value: string, max: number): string {
  let n = 0;
  for (const ch of value) {
    const c = ch.codePointAt(0) ?? 0;
    if (c <= 0x1f || c === 0x7f) bad(name);
    n += 1;
  }
  if (n < 1 || n > max) bad(name);
  return value;
}

/** An integer of decimal digits from `min` to `max`. */
function integer(name: string, value: string, min: number, max: number): number {
  if (!DIGITS.test(value)) bad(name);
  const n = Number(value);
  if (n < min || n > max) bad(name);
  return n;
}

/** A row's time in the form the answer writes it, within what a range may name. */
export function eventTime(name: string, value: string): string {
  const m = EVENT_TIME.exec(value);
  if (!m) return bad(name);
  instant(name, `${m[1]}T${m[2]}.${m[3]}Z`);
  return value;
}

/** A UUID in canonical text form, either case, read in lower case. */
export function uuid(name: string, value: string): string {
  if (!UUID.test(value)) bad(name);
  return value.toLowerCase();
}

/** The 16 bytes of an IPv6 address Node's `isIPv6` admits, without a zone. */
function ipv6Bytes(value: string): number[] {
  let s = value;
  // An IPv4 address in the last 32 bits, as two groups.
  const tail = s.slice(s.lastIndexOf(":") + 1);
  if (tail.includes(".")) {
    const [a, b, c, d] = tail.split(".").map(Number) as [number, number, number, number];
    const high = ((a << 8) | b).toString(16);
    const low = ((c << 8) | d).toString(16);
    s = `${s.slice(0, s.length - tail.length)}${high}:${low}`;
  }
  const halves = s.split("::");
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length > 1 && halves[1] ? halves[1].split(":") : [];
  const fill = halves.length > 1 ? 8 - left.length - right.length : 0;
  const groups = [...left, ...Array<string>(fill).fill("0"), ...right];
  if (groups.length !== 8) bad("ip");
  return groups.flatMap((g) => {
    const n = Number.parseInt(g, 16);
    return [n >> 8, n & 0xff];
  });
}

/** §1's `ip`: an IPv4 or IPv6 address, the range of that address alone, or a CIDR range of
 *  either; as the first and the last address of the range, in IPv6 space. */
function addressRange(value: string): AddressRange {
  const slash = value.indexOf("/");
  const address = slash === -1 ? value : value.slice(0, slash);
  const prefixText = slash === -1 ? null : value.slice(slash + 1);
  let bytes: number[];
  let prefix: number;
  if (isIPv4(address)) {
    bytes = [...Array<number>(10).fill(0), 0xff, 0xff, ...address.split(".").map(Number)];
    prefix = 96 + (prefixText === null ? 32 : integer("ip", prefixText, 0, 32));
  } else if (isIPv6(address) && !address.includes("%")) {
    bytes = ipv6Bytes(address);
    prefix = prefixText === null ? 128 : integer("ip", prefixText, 0, 128);
  } else {
    return bad("ip");
  }
  const lo: number[] = [];
  const hi: number[] = [];
  for (let i = 0; i < 16; i++) {
    const bits = Math.max(0, Math.min(8, prefix - i * 8));
    const mask = bits === 0 ? 0 : (0xff << (8 - bits)) & 0xff;
    lo.push((bytes[i] ?? 0) & mask);
    hi.push(((bytes[i] ?? 0) & mask) | (~mask & 0xff));
  }
  const hex = (b: number[]) => Buffer.from(b).toString("hex");
  return { lo: hex(lo), hi: hex(hi) };
}

/** A cursor the api issued: base64url of `{ "t": <event_time>, "id": <event_id> }`, in that form
 *  alone (§Data contracts §3). */
function decodeCursor(raw: string): { t: string; id: string } {
  if (!BASE64URL.test(raw)) bad("cursor");
  let value: unknown;
  try {
    value = JSON.parse(Buffer.from(raw, "base64url").toString("utf8"));
  } catch {
    return bad("cursor");
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) bad("cursor");
  const record = value as Record<string, unknown>;
  if (Object.keys(record).sort().join(",") !== "id,t") bad("cursor");
  const { t, id } = record;
  if (typeof t !== "string" || typeof id !== "string") return bad("cursor");
  return { t: eventTime("cursor", t), id: uuid("cursor", id) };
}

/** The cursor of the page that ends at a row: its time and its event id. */
export function encodeCursor(t: string, id: string): string {
  return Buffer.from(JSON.stringify({ t, id })).toString("base64url");
}

/** The range and the page, common to both routes, in §Data contracts §4's order: the range
 *  required, its form, its width; then the page. */
function rangeAndPage(q: Map<string, string | string[]>) {
  const from = q.get("from") as string | undefined;
  const to = q.get("to") as string | undefined;
  if (from === undefined || to === undefined) {
    throw new BadRequestError("range required", "range_required");
  }
  const fromMs = instant("from", from);
  const toMs = instant("to", to);
  if (fromMs >= toMs) bad("range: from is not before to");
  if (toMs - fromMs > MAX_RANGE_MS) throw new BadRequestError("range too wide", "range_too_wide");
  const rawLimit = q.get("limit") as string | undefined;
  let limit = DEFAULT_PAGE;
  if (rawLimit !== undefined) {
    if (!DIGITS.test(rawLimit)) bad("limit");
    limit = Number(rawLimit);
    if (limit < 1) bad("limit");
    if (limit > MAX_PAGE) throw new BadRequestError("page too large", "page_too_large");
  }
  return { from, to, fromCh: chLiteral(from), toCh: chLiteral(to), limit };
}

/** The cursor, when given, and its `after` in the audit row. */
function cursorOf(q: Map<string, string | string[]>, detail: Record<string, string>) {
  const raw = q.get("cursor") as string | undefined;
  if (raw === undefined) return undefined;
  const after = decodeCursor(raw);
  detail.after = `${after.t},${after.id}`;
  return after;
}

/** `GET /v1/events`'s parameters (§1). */
export function parseSearch(raw: unknown): ExplorerParams {
  const q = given(raw, SEARCH);
  const range = rangeAndPage(q);
  const detail: Record<string, string> = {
    from: range.from,
    to: range.to,
    limit: String(range.limit),
  };
  const p: ExplorerParams = { ...range, classes: [...EVENT_CLASSES], detail };
  const str = (name: string) => q.get(name) as string | undefined;

  const agent = str("agent_id");
  if (agent !== undefined) {
    p.agentId = uuid("agent_id", agent);
    detail.agent_id = p.agentId;
  }
  const classes = q.get("class_uid") as string[] | undefined;
  if (classes !== undefined) {
    const ids = classes.map((c) => {
      const n = DIGITS.test(c) ? Number(c) : Number.NaN;
      if (!(EVENT_CLASSES as readonly number[]).includes(n)) bad("class_uid");
      return n;
    });
    if (new Set(ids).size !== ids.length) bad("class_uid: a class given twice");
    p.classes = ids;
    detail.class_uid = ids.join(",");
  }
  const texts: [name: string, key: keyof ExplorerParams, max: number][] = [
    ["image", "image", 260],
    ["parent_image", "parentImage", 260],
    ["process_uid", "processUid", 128],
    ["user_uid", "userUid", 256],
    ["user_name", "userName", 256],
    ["user_domain", "userDomain", 256],
  ];
  for (const [name, key, max] of texts) {
    const value = str(name);
    if (value === undefined) continue;
    const checked = text(name, value, max);
    (p as unknown as Record<string, string>)[key] = checked;
    detail[name] = checked;
  }
  const ip = str("ip");
  if (ip !== undefined) {
    p.ip = addressRange(ip);
    detail.ip = ip;
  }
  const port = str("port");
  if (port !== undefined) {
    p.port = integer("port", port, 1, 65_535);
    detail.port = String(p.port);
  }
  const logonType = str("logon_type_id");
  if (logonType !== undefined) {
    p.logonTypeId = integer("logon_type_id", logonType, 0, 255);
    detail.logon_type_id = String(p.logonTypeId);
  }
  const after = cursorOf(q, detail);
  if (after !== undefined) p.after = after;
  return p;
}

/** `GET /v1/events/timeline`'s parameters (§2): the agent required. */
export function parseTimeline(raw: unknown): ExplorerParams & { agentId: string } {
  const q = given(raw, TIMELINE);
  const range = rangeAndPage(q);
  const agent = q.get("agent_id") as string | undefined;
  if (agent === undefined) bad("agent_id: required");
  const detail: Record<string, string> = {
    from: range.from,
    to: range.to,
    limit: String(range.limit),
  };
  const p = {
    ...range,
    agentId: uuid("agent_id", agent as string),
    classes: [...EVENT_CLASSES],
    detail,
  };
  const after = cursorOf(q, detail);
  return after === undefined ? p : { ...p, after };
}

/** Whether a search carries a filter on a logon's user name or domain, which only an admin and
 *  an analyst may give (§Operational §2, step 2). */
export function carriesUserFilter(raw: unknown): boolean {
  const query = (raw ?? {}) as Record<string, unknown>;
  return ["user_name", "user_domain"].some((name) => {
    const value = query[name];
    return value !== undefined && value !== "";
  });
}
