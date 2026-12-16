import { BlockList, isIP } from "node:net";
import { withPool } from "./stores.js";
import type { DetectConfig } from "./types.js";

// SPEC-031 §Operational §2 — the org's detection controls in a cycle: the rules it disabled and
// its active suppressions, read once per cycle before the events (§2 step 1), and the suppression
// a match finds (step 4). A suppression applies to a match of its rule in its org when every
// condition it sets holds for the attributes of the match's source event (§Data contracts §2):
// a path or a user name equal to the event's whole, both sides lowercased as the evaluator
// lowercases a rule's values; an address inside the network, of the same family. Whether a
// suppression is active is the database's clock at the read, never an event's time. Each
// address test is Node's `net.BlockList`.

/** The most active suppressions a cycle reads (SPEC-031 §Operational §2, Decision record 15). */
export const SUPPRESSIONS_READ_LIMIT = 1000;

/** An active suppression as the controls' read returns its row. */
export interface SuppressionRow {
  suppression_id: string;
  rule_id: string;
  agent_id: string | null;
  image: string | null;
  parent_image: string | null;
  /** A `cidr` as Postgres prints it, `192.0.2.0/24` or `2001:db8::/64`. */
  src_ip: string | null;
  dst_ip: string | null;
  user_name: string | null;
}

/** A network condition: its family and the list that holds it. */
interface Network {
  family: 4 | 6;
  list: BlockList;
}

/** A suppression as the cycle matches it: its paths and its user name lowercased. */
export interface Suppression {
  suppressionId: string;
  ruleId: string;
  agentId: string | null;
  image: string | null;
  parentImage: string | null;
  srcIp: Network | null;
  dstIp: Network | null;
  userName: string | null;
}

/** The org's controls for one cycle. */
export interface DetectionControls {
  /** The ids of the rules the org disabled. */
  disabledRules: ReadonlySet<string>;
  /** The active suppressions of each rule, in the read's order, `(created_at, suppression_id)`. */
  suppressionsByRule: ReadonlyMap<string, readonly Suppression[]>;
  /** The read returned SUPPRESSIONS_READ_LIMIT rows: those past it were not read. */
  capped: boolean;
}

/**
 * The attributes of a match's source event that a condition reads (SPEC-031 §Data contracts
 * §2), by its rule's class. A logon's user name is held here, in memory, to check a `user_name`
 * condition; it is never persisted (§Data contracts §3).
 */
export interface EventAttributes {
  image?: string | null;
  parentImage?: string | null;
  srcIp?: string | null;
  dstIp?: string | null;
  userUid?: string | null;
  userName?: string | null;
}

/** The members of a source event the attributes are taken from; an event carries those of its
 *  class (a process's image and resolved parent, a connection's or a logon's addresses, a logon's
 *  user, a connection's actor's image, SPEC-034 §Data contracts §1). */
export interface SourceEventMembers {
  imageFileName?: string | null;
  parentImage?: string | null;
  image?: string | null;
  srcIp?: string | null;
  dstIp?: string | null;
  userUid?: string | null;
  userName?: string | null;
}

/** A network in CIDR form, `address/prefix`, or null when it is not one. */
export function parseNetwork(text: string): Network | null {
  const slash = text.lastIndexOf("/");
  const address = slash === -1 ? text : text.slice(0, slash);
  const family = isIP(address);
  if (family !== 4 && family !== 6) return null;
  const max = family === 4 ? 32 : 128;
  const prefix = slash === -1 ? max : Number(text.slice(slash + 1));
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > max) return null;
  const list = new BlockList();
  list.addSubnet(address, prefix, family === 4 ? "ipv4" : "ipv6");
  return { family, list };
}

/** Whether `address`, an event's, lies in `network`: of the same family, and inside it. An empty
 *  or unreadable address lies in none. */
function inNetwork(network: Network, address: string | null | undefined): boolean {
  if (address === null || address === undefined || address === "") return false;
  const family = isIP(address);
  if (family !== network.family) return false;
  return network.list.check(address, family === 4 ? "ipv4" : "ipv6");
}

const lower = (value: string | null): string | null =>
  value === null ? null : value.toLowerCase();

/** A row of the read as the cycle matches it. A network the row cannot carry matches nothing:
 *  the column's type admits none, so it is refused loudly rather than read as no condition. */
function suppressionOf(row: SuppressionRow): Suppression {
  const network = (text: string | null): Network | null => {
    if (text === null) return null;
    const parsed = parseNetwork(text);
    if (parsed === null) {
      throw new Error(`suppression ${row.suppression_id}: unreadable network condition`);
    }
    return parsed;
  };
  return {
    suppressionId: row.suppression_id,
    ruleId: row.rule_id,
    agentId: lower(row.agent_id),
    image: lower(row.image),
    parentImage: lower(row.parent_image),
    srcIp: network(row.src_ip),
    dstIp: network(row.dst_ip),
    userName: lower(row.user_name),
  };
}

/** The controls of the disabled rules' ids and the active suppressions' rows, in the read's
 *  order. */
export function controlsFrom(
  disabledRules: readonly string[],
  rows: readonly SuppressionRow[],
  capped = false,
): DetectionControls {
  const suppressionsByRule = new Map<string, Suppression[]>();
  for (const row of rows) {
    const s = suppressionOf(row);
    const list = suppressionsByRule.get(s.ruleId);
    if (list === undefined) suppressionsByRule.set(s.ruleId, [s]);
    else list.push(s);
  }
  return { disabledRules: new Set(disabledRules), suppressionsByRule, capped };
}

/**
 * The org's controls (SPEC-031 §Operational §2 step 1): two statements on the cycle's pool, the
 * org's disabled rules (the state's primary key) and its active suppressions, `revoked_at IS
 * NULL AND expires_at > now()` by the database's clock, ordered by `(created_at,
 * suppression_id)`, at most SUPPRESSIONS_READ_LIMIT (the partial index of the active ones). A
 * failure rejects, and the cycle with it, before any event is evaluated.
 */
export async function readDetectionControls(config: DetectConfig): Promise<DetectionControls> {
  return withPool(config, async (pool) => {
    const disabled = await pool.query<{ rule_id: string }>(
      "SELECT rule_id FROM rule_states WHERE org_id = $1 AND NOT enabled",
      [config.orgId],
    );
    const active = await pool.query<SuppressionRow>(
      `SELECT suppression_id, rule_id, agent_id, image, parent_image,
              src_ip::text AS src_ip, dst_ip::text AS dst_ip, user_name
         FROM alert_suppressions
        WHERE org_id = $1 AND revoked_at IS NULL AND expires_at > now()
        ORDER BY created_at, suppression_id
        LIMIT $2`,
      [config.orgId, SUPPRESSIONS_READ_LIMIT],
    );
    return controlsFrom(
      disabled.rows.map((r) => r.rule_id),
      active.rows,
      active.rows.length >= SUPPRESSIONS_READ_LIMIT,
    );
  });
}

/** A path or user name condition: unset, or equal to the event's value whole, lowercased. An
 *  absent value (an unresolved parent, a member the event's class does not carry) never equals. */
function sameText(condition: string | null, value: string | null | undefined): boolean {
  if (condition === null) return true;
  return value !== null && value !== undefined && value.toLowerCase() === condition;
}

/** Whether every condition `s` sets holds for the match of `agentId` with `attributes`. */
function holds(s: Suppression, agentId: string, attributes: EventAttributes): boolean {
  return (
    (s.agentId === null || s.agentId === agentId.toLowerCase()) &&
    sameText(s.image, attributes.image) &&
    sameText(s.parentImage, attributes.parentImage) &&
    (s.srcIp === null || inNetwork(s.srcIp, attributes.srcIp)) &&
    (s.dstIp === null || inNetwork(s.dstIp, attributes.dstIp)) &&
    sameText(s.userName, attributes.userName)
  );
}

/**
 * The suppression a match of `ruleId` finds (SPEC-031 §Operational §2 step 4): the first of the
 * rule's own suppressions, in the read's order, whose conditions all hold; null when none does.
 * A suppression without conditions holds for every match of its rule.
 */
export function findSuppression(
  controls: DetectionControls,
  ruleId: string,
  agentId: string,
  attributes: EventAttributes,
): Suppression | null {
  const list = controls.suppressionsByRule.get(ruleId);
  if (list === undefined) return null;
  return list.find((s) => holds(s, agentId, attributes)) ?? null;
}

/** The attributes of a source event a condition reads, by its rule's class (§Data contracts §2):
 *  a process's image and resolved parent; a connection's actor's image (SPEC-034 §Operational §2;
 *  none when it did not resolve) and its two addresses; a logon's source address, SID and user
 *  name. A class a later SPEC adds carries none until a SPEC gives it some. For a correlation's
 *  end (`correlation`), no user name: a `user_name` condition holds for no correlation alert
 *  (SPEC-034 §Operational §2, §Open questions 1). */
export function eventAttributes(
  classUid: number,
  event: SourceEventMembers,
  correlation = false,
): EventAttributes {
  switch (classUid) {
    case 1007:
      return { image: event.imageFileName ?? null, parentImage: event.parentImage ?? null };
    case 4001:
      return { image: event.image ?? null, srcIp: event.srcIp ?? null, dstIp: event.dstIp ?? null };
    case 3002:
      return {
        srcIp: event.srcIp ?? null,
        userUid: event.userUid ?? null,
        userName: correlation ? null : (event.userName ?? null),
      };
    default:
      return {};
  }
}

/**
 * An alert's matched attributes (SPEC-031 §Data contracts §3), by its rule's class: a process's
 * `image` and `parent_image`, a connection's actor's `image` (SPEC-034 §Operational §2) and its
 * `src_ip` and `dst_ip`, a logon's `user_uid` and `src_ip` and never its user name. A key is
 * absent when its value is empty or unknown.
 */
export function matchFields(classUid: number, attributes: EventAttributes): Record<string, string> {
  const pairs: [string, string | null | undefined][] =
    classUid === 1007
      ? [
          ["image", attributes.image],
          ["parent_image", attributes.parentImage],
        ]
      : classUid === 4001
        ? [
            ["image", attributes.image],
            ["src_ip", attributes.srcIp],
            ["dst_ip", attributes.dstIp],
          ]
        : classUid === 3002
          ? [
              ["user_uid", attributes.userUid],
              ["src_ip", attributes.srcIp],
            ]
          : [];
  const fields: Record<string, string> = {};
  for (const [key, value] of pairs) {
    if (typeof value === "string" && value !== "") fields[key] = value;
  }
  return fields;
}
