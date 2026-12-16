import { isIP } from "node:net";
import { z } from "zod";

// SPEC-031 §Data contracts §2 — a suppression's conditions as the api takes them at its creation:
// each of §2's keys, of the class of the rule it suppresses; a path or a user name of the code
// points it allows, with no C0 control character and no DEL, matched as given; an address or a
// network in CIDR form, refused when a host bit of its network is set.

/** A rule's id (SPEC-016 §Data contracts §1). */
export const RULE_ID = /^rule[.][a-z0-9_]+$/;

const CANONICAL_UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The condition keys, in §2's order. */
export const CONDITION_KEYS = [
  "agent_id",
  "image",
  "parent_image",
  "src_ip",
  "dst_ip",
  "user_name",
] as const;
export type ConditionKey = (typeof CONDITION_KEYS)[number];

/** The classes whose rules carry each condition; `agent_id` is every class's. `image` is a
 *  connection's too, its actor's image (SPEC-034 §Operational §2). */
const CONDITION_CLASSES: Readonly<Record<ConditionKey, readonly number[] | "any">> = {
  agent_id: "any",
  image: [1007, 4001],
  parent_image: [1007],
  src_ip: [4001, 3002],
  dst_ip: [4001],
  user_name: [3002],
};

/** Whether a rule of `classUid` carries the condition `key`. */
export function conditionApplies(key: ConditionKey, classUid: number): boolean {
  const classes = CONDITION_CLASSES[key];
  return classes === "any" || classes.includes(classUid);
}

/** Whether `s` holds a C0 control character or DEL. */
function hasControl(s: string): boolean {
  for (const ch of s) {
    const c = ch.codePointAt(0) ?? 0;
    if (c < 0x20 || c === 0x7f) return true;
  }
  return false;
}

/** A path or a user name of 1 to `max` code points, without a control character. */
const conditionText = (max: number) =>
  z.string().refine((s) => {
    const n = [...s].length;
    return n >= 1 && n <= max && !hasControl(s);
  });

/** An IPv6 address's 16 bytes, its IPv4 tail included, or null. */
function ipv6Bytes(text: string): number[] | null {
  if (text.includes("%")) return null;
  let s = text;
  let v4: number[] = [];
  const lastColon = s.lastIndexOf(":");
  if (s.slice(lastColon + 1).includes(".")) {
    v4 = s
      .slice(lastColon + 1)
      .split(".")
      .map(Number);
    s = `${s.slice(0, lastColon + 1)}0:0`;
  }
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const groups = (part: string | undefined) =>
    part === undefined || part === "" ? [] : part.split(":").map((g) => Number.parseInt(g, 16));
  const left = groups(halves[0]);
  const right = groups(halves[1]);
  const all =
    halves.length === 2
      ? [...left, ...new Array<number>(8 - left.length - right.length).fill(0), ...right]
      : left;
  if (all.length !== 8 || all.some((g) => !Number.isInteger(g) || g < 0 || g > 0xffff)) {
    return null;
  }
  const bytes = all.flatMap((g) => [g >> 8, g & 0xff]);
  if (v4.length === 4) bytes.splice(12, 4, ...v4);
  return bytes;
}

/**
 * An address, or a network in CIDR form, IPv4 or IPv6, as its network: `address/prefix`, the
 * prefix 32 or 128 for an address. Null when it is neither, or when a host bit of the network is
 * set.
 */
export function conditionNetwork(text: string): string | null {
  const slash = text.indexOf("/");
  const address = slash === -1 ? text : text.slice(0, slash);
  const family = isIP(address);
  if (family !== 4 && family !== 6) return null;
  const max = family === 4 ? 32 : 128;
  const prefixText = slash === -1 ? String(max) : text.slice(slash + 1);
  if (!/^[0-9]{1,3}$/.test(prefixText)) return null;
  const prefix = Number(prefixText);
  if (prefix > max) return null;
  const bytes = family === 4 ? address.split(".").map(Number) : ipv6Bytes(address);
  if (bytes === null) return null;
  for (let bit = prefix; bit < max; bit++) {
    if (((bytes[bit >> 3] ?? 0) >> (7 - (bit & 7))) & 1) return null;
  }
  return `${address}/${prefix}`;
}

const network = z
  .string()
  .max(64)
  .transform((s, ctx) => {
    const n = conditionNetwork(s);
    if (n === null) {
      ctx.addIssue({ code: "custom", message: "not a network" });
      return z.NEVER;
    }
    return n;
  });

/** A suppression's conditions: any of §2's keys, no other. */
export const Conditions = z
  .object({
    agent_id: z
      .string()
      .regex(CANONICAL_UUID)
      .transform((s) => s.toLowerCase())
      .optional(),
    image: conditionText(1024).optional(),
    parent_image: conditionText(1024).optional(),
    src_ip: network.optional(),
    dst_ip: network.optional(),
    user_name: conditionText(256).optional(),
  })
  .strict();
export type ConditionsInput = z.infer<typeof Conditions>;

/** A reason: 1 to 500 code points, as the columns' CHECK counts them, and no NUL, which
 *  Postgres's text refuses. */
export const reason = z.string().refine((s) => {
  const n = [...s].length;
  return n >= 1 && n <= 500 && !s.includes(String.fromCharCode(0));
});

/** A number of days, 1 to 90 (§Data contracts §4). */
const days = z.number().int().min(1).max(90);

/** `POST /v1/suppressions`. */
export const SuppressionBody = z
  .object({ rule_id: z.string().regex(RULE_ID), conditions: Conditions, days, reason })
  .strict();

/** `POST /v1/suppressions/:id/expiry`. */
export const ExpiryBody = z.object({ days }).strict();

/** `POST /v1/rules/:rule_id/state`. */
export const RuleStateBody = z.object({ enabled: z.boolean(), reason }).strict();
