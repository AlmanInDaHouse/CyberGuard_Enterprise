import type { ClickHouseClient } from "@clickhouse/client";
import type { Pool, PoolClient } from "pg";
import type { z } from "zod";
import { appendAudit } from "../auth/audit.js";
import type { RequestContext } from "../auth/service.js";
import { FINAL_EXCEPTION_AS_ROW, clickHouseRows } from "../clickhouse-rows.js";
import { BadRequestError, ConflictError, NotFoundError, StoreUnavailableError } from "../errors.js";
import {
  UUID,
  before,
  clampLimit,
  decodeCursor,
  encodeCursor,
  sessionOf,
  single,
} from "../fleet/paging.js";
import { ALERT_COLS, type AlertRow, mapAlert } from "../read/queries.js";
import type { Page, ResolvedAlert } from "../read/types.js";
import { asStore, fromStore, inTransaction } from "../stores.js";
import { decodeHistoryCursor, isoTime } from "../triage/service.js";
import {
  CONDITION_KEYS,
  type ConditionKey,
  type ExpiryBody,
  RULE_ID,
  type RuleStateBody,
  type SuppressionBody,
  conditionApplies,
} from "./conditions.js";

/**
 * SPEC-031 §Data contracts §4 and §5, §Operational §1, §4 and §5 — the rules and their state in
 * the org, the suppressions, an alert's detail and the controls' history.
 *
 * The rules are ingest's catalog, which ingest writes at its start; the api reads it, the rule
 * states and the suppressions through `cg_incident_reader`, and writes the states and the
 * suppressions by the columns ADR-0022's Amendment 2026-12-15 (SPEC-031) grants it. Ingest's
 * triggers set the time of each creation, revocation and change of state, bound a suppression's
 * expiry to 90 days after its creation, refuse any other change, and write the owner's history.
 * Each change commits with its `audit_log` row: a failure of the row rolls the change back and
 * answers 503. An email is read from `users` when the answer is built; `null` for a user no
 * longer in the org.
 */

/** The most active suppressions an org holds (§Operational §4, Decision record 15). */
export const ACTIVE_SUPPRESSIONS_LIMIT = 500;
/** How often a creation runs again when a concurrent one of the org made it fail. */
const CREATE_ATTEMPTS = 3;

/** A rule's state in the org, as a rule object answers it. */
export interface RuleState {
  enabled: boolean;
  reason: string;
  changed_at: string;
  changed_by_email: string | null;
}

/** A rule object (§Data contracts §5). */
export interface RuleObject {
  rule_id: string;
  title: string;
  level: string;
  severity_id: number;
  category: string;
  class_uid: number;
  cg_mitre: { tactics: string[]; techniques: string[] };
  loaded: boolean;
  enabled: boolean;
  state: RuleState | null;
  alerts_30d: number;
  suppressed_30d: number;
  active_suppressions: number;
}

/** A suppression object (§Data contracts §5). */
export interface SuppressionObject {
  suppression_id: string;
  rule_id: string;
  rule_title: string;
  conditions: Partial<Record<ConditionKey, string | null>>;
  withheld: string[];
  reason: string;
  created_at: string;
  created_by_email: string | null;
  expires_at: string;
  revoked_at: string | null;
  revoked_by_email: string | null;
  state: "active" | "expired" | "revoked";
  alerts_suppressed: number;
}

/** An alert detail object (§Data contracts §5). */
export interface AlertDetail extends ResolvedAlert {
  agent_id: string;
  source_events: string[];
  match_fields: Record<string, string> | null;
  user_name: string | null;
  withheld: string[];
  suppression: SuppressionObject | null;
}

/** A row of the controls' history, `org_id` aside. */
export interface DetectionHistoryItem {
  history_id: string;
  object_kind: string;
  object_id: string;
  field: string;
  old_value: string | null;
  new_value: string | null;
  reason: string | null;
  changed_at: string;
  changed_by_role: string;
}

/** What a read runs on: the pool, or a write's client inside its transaction. */
type Db = Pool | PoolClient;

interface RuleRow {
  rule_id: string;
  title: string;
  level: string;
  severity_id: number;
  category: string;
  class_uid: number;
  cg_mitre: { tactics: string[]; techniques: string[] };
  loaded: boolean;
  state_enabled: boolean | null;
  state_reason: string | null;
  state_changed_at: Date | null;
  state_changed_by_email: string | null;
  alerts_30d: number;
  suppressed_30d: number;
  active_suppressions: number;
}

/** The catalog's rules with the org's state and counts; `$1` is the org. The counts are those of
 *  the last 30 days by the database's clock, an alert without a suppression and with one apart. */
const RULE_SELECT = `
  SELECT r.rule_id, r.title, r.level, r.severity_id, r.category, r.class_uid, r.cg_mitre, r.loaded,
         s.enabled AS state_enabled, s.reason AS state_reason, s.changed_at AS state_changed_at,
         (SELECT u.email FROM users u
           WHERE u.user_id = s.changed_by AND u.org_id = s.org_id) AS state_changed_by_email,
         c.alerts_30d, c.suppressed_30d, k.active_suppressions
    FROM ingest.detection_rules r
    LEFT JOIN ingest.rule_states s ON s.org_id = $1 AND s.rule_id = r.rule_id
    CROSS JOIN LATERAL (
      SELECT (count(*) FILTER (WHERE a.suppression_id IS NULL))::int AS alerts_30d,
             (count(*) FILTER (WHERE a.suppression_id IS NOT NULL))::int AS suppressed_30d
        FROM ingest.alerts a
       WHERE a.org_id = $1 AND a.rule_id = r.rule_id
         AND a.created_at > now() - interval '30 days') c
    CROSS JOIN LATERAL (
      SELECT count(*)::int AS active_suppressions
        FROM ingest.alert_suppressions x
       WHERE x.org_id = $1 AND x.rule_id = r.rule_id
         AND x.revoked_at IS NULL AND x.expires_at > now()) k`;

function ruleObject(row: RuleRow): RuleObject {
  const state =
    row.state_enabled === null
      ? null
      : {
          enabled: row.state_enabled,
          reason: row.state_reason ?? "",
          changed_at: (row.state_changed_at as Date).toISOString(),
          changed_by_email: row.state_changed_by_email,
        };
  return {
    rule_id: row.rule_id,
    title: row.title,
    level: row.level,
    severity_id: row.severity_id,
    category: row.category,
    class_uid: row.class_uid,
    cg_mitre: row.cg_mitre,
    loaded: row.loaded,
    enabled: state === null ? true : state.enabled,
    state,
    alerts_30d: row.alerts_30d,
    suppressed_30d: row.suppressed_30d,
    active_suppressions: row.active_suppressions,
  };
}

async function readRule(db: Db, orgId: string, ruleId: string): Promise<RuleObject | null> {
  const r = await fromStore(() =>
    db.query<RuleRow>(`${RULE_SELECT} WHERE r.rule_id = $2`, [orgId, ruleId]),
  );
  const row = r.rows[0];
  return row ? ruleObject(row) : null;
}

interface SuppressionRow {
  suppression_id: string;
  rule_id: string;
  rule_title: string;
  agent_id: string | null;
  image: string | null;
  parent_image: string | null;
  src_ip: string | null;
  dst_ip: string | null;
  user_name: string | null;
  reason: string;
  created_at: Date;
  created_by_email: string | null;
  expires_at: Date;
  revoked_at: Date | null;
  revoked_by_email: string | null;
  state: "active" | "expired" | "revoked";
  alerts_suppressed: number;
  micros: string;
}

/** The suppressions with their rule's title, authors' emails, state by the database's clock and
 *  count of alerts; `x` is the suppression. */
const SUPPRESSION_SELECT = `
  SELECT x.suppression_id, x.rule_id, r.title AS rule_title, x.agent_id::text AS agent_id,
         x.image, x.parent_image, x.src_ip::text AS src_ip, x.dst_ip::text AS dst_ip, x.user_name,
         x.reason, x.created_at, x.expires_at, x.revoked_at,
         (SELECT u.email FROM users u
           WHERE u.user_id = x.created_by AND u.org_id = x.org_id) AS created_by_email,
         (SELECT u.email FROM users u
           WHERE u.user_id = x.revoked_by AND u.org_id = x.org_id) AS revoked_by_email,
         CASE WHEN x.revoked_at IS NOT NULL THEN 'revoked'
              WHEN x.expires_at <= now() THEN 'expired'
              ELSE 'active' END AS state,
         (SELECT count(*)::int FROM ingest.alerts a
           WHERE a.suppression_id = x.suppression_id) AS alerts_suppressed,
         (extract(epoch FROM x.created_at) * 1000000)::bigint::text AS micros
    FROM ingest.alert_suppressions x
    JOIN ingest.detection_rules r ON r.rule_id = x.rule_id`;

/** A suppression object for `role`: a viewer reads a `user_name` condition as withheld. */
function suppressionObject(row: SuppressionRow, role: string): SuppressionObject {
  const conditions: Partial<Record<ConditionKey, string | null>> = {};
  const withheld: string[] = [];
  for (const key of CONDITION_KEYS) {
    const value = row[key];
    if (value === null) continue;
    if (key === "user_name" && role === "viewer") {
      conditions[key] = null;
      withheld.push(key);
    } else {
      conditions[key] = value;
    }
  }
  return {
    suppression_id: row.suppression_id,
    rule_id: row.rule_id,
    rule_title: row.rule_title,
    conditions,
    withheld,
    reason: row.reason,
    created_at: row.created_at.toISOString(),
    created_by_email: row.created_by_email,
    expires_at: row.expires_at.toISOString(),
    revoked_at: row.revoked_at === null ? null : row.revoked_at.toISOString(),
    revoked_by_email: row.revoked_by_email,
    state: row.state,
    alerts_suppressed: row.alerts_suppressed,
  };
}

async function readSuppression(
  db: Db,
  orgId: string,
  id: string,
  role: string,
): Promise<SuppressionObject | null> {
  const r = await fromStore(() =>
    db.query<SuppressionRow>(
      `${SUPPRESSION_SELECT} WHERE x.suppression_id = $1 AND x.org_id = $2`,
      [id, orgId],
    ),
  );
  const row = r.rows[0];
  return row ? suppressionObject(row, role) : null;
}

/** A serialization failure: a concurrent creation of the org read what this one wrote. */
function serializationFailure(err: unknown): boolean {
  return (
    err instanceof StoreUnavailableError &&
    (err.cause as { code?: unknown } | undefined)?.code === "40001"
  );
}

/** A rule cursor, `{ r }`: a rule id, else 400. */
function decodeRuleCursor(raw: unknown): string {
  if (typeof raw !== "string") throw new BadRequestError("malformed cursor");
  let value: unknown;
  try {
    value = JSON.parse(Buffer.from(raw, "base64url").toString());
  } catch {
    throw new BadRequestError("cursor does not decode");
  }
  const id = (value as { r?: unknown } | null)?.r;
  if (typeof id !== "string" || !RULE_ID.test(id)) throw new BadRequestError("malformed cursor");
  return id;
}

const SUPPRESSION_STATES = ["active", "expired", "revoked"] as const;

/** A history filter's object id: a rule's id, or a suppression's in canonical form. */
function historyObjectId(raw: string | undefined): string | undefined {
  if (raw === undefined) return undefined;
  if (RULE_ID.test(raw)) return raw;
  if (UUID.test(raw)) return raw.toLowerCase();
  throw new BadRequestError("malformed object_id");
}

export function createDetectionService(rawPool: Pool, ch: ClickHouseClient) {
  const pool = asStore(rawPool);

  /** `GET /v1/rules`: the loaded rules, by `rule_id`. */
  async function listRules(query: unknown, ctx: RequestContext): Promise<Page<RuleObject>> {
    const session = sessionOf(ctx);
    const q = (query ?? {}) as Record<string, unknown>;
    const limit = clampLimit(q.limit);
    const rawCursor = single(q.cursor);
    const after = rawCursor === undefined ? null : decodeRuleCursor(rawCursor);
    const args: unknown[] = [session.org_id];
    const where = ["r.loaded"];
    if (after !== null) {
      args.push(after);
      where.push(`r.rule_id > $${args.length}`);
    }
    args.push(limit + 1);
    const r = await fromStore(() =>
      rawPool.query<RuleRow>(
        `${RULE_SELECT} WHERE ${where.join(" AND ")} ORDER BY r.rule_id LIMIT $${args.length}`,
        args,
      ),
    );
    const rows = r.rows.slice(0, limit);
    const last = rows.at(-1);
    return {
      items: rows.map(ruleObject),
      next_cursor:
        r.rows.length > limit && last
          ? Buffer.from(JSON.stringify({ r: last.rule_id })).toString("base64url")
          : null,
    };
  }

  /** `GET /v1/rules/:rule_id`: one rule of the catalog, loaded or not, else 404. */
  async function getRule(ruleId: string, ctx: RequestContext): Promise<RuleObject> {
    const session = sessionOf(ctx);
    const rule = await readRule(rawPool, session.org_id, ruleId);
    if (!rule) throw new NotFoundError();
    return rule;
  }

  /**
   * `POST /v1/rules/:rule_id/state` (§Operational §5): under the state row's lock, with its
   * `rule.disable` or `rule.enable` row. 404 for a rule the catalog does not hold, `409
   * rule_not_loaded` for one the last start did not load, `409 state_unchanged` for the state it
   * has. A first state is inserted; one a concurrent request inserted first is locked and read.
   */
  async function setRuleState(
    ruleId: string,
    body: z.infer<typeof RuleStateBody>,
    ctx: RequestContext,
  ): Promise<RuleObject> {
    const session = sessionOf(ctx);
    return inTransaction(pool, async (db) => {
      const rule = await db.query<{ loaded: boolean }>(
        "SELECT loaded FROM ingest.detection_rules WHERE rule_id = $1",
        [ruleId],
      );
      const catalogued = rule.rows[0];
      if (!catalogued) throw new NotFoundError();
      if (!catalogued.loaded) throw new ConflictError("rule not loaded", "rule_not_loaded");
      for (let attempt = 0; ; attempt++) {
        const locked = await db.query<{ enabled: boolean }>(
          `SELECT enabled FROM ingest.rule_states
            WHERE org_id = $1 AND rule_id = $2 FOR UPDATE`,
          [session.org_id, ruleId],
        );
        const current = locked.rows[0]?.enabled ?? true;
        if (current === body.enabled) throw new ConflictError("same state", "state_unchanged");
        if (locked.rows.length === 1) {
          await db.query(
            `UPDATE ingest.rule_states SET enabled = $3, reason = $4, changed_by = $5
              WHERE org_id = $1 AND rule_id = $2`,
            [session.org_id, ruleId, body.enabled, body.reason, session.user_id],
          );
          break;
        }
        const inserted = await db.query(
          `INSERT INTO ingest.rule_states (org_id, rule_id, enabled, reason, changed_by)
           VALUES ($1, $2, $3, $4, $5)
           ON CONFLICT (org_id, rule_id) DO NOTHING`,
          [session.org_id, ruleId, body.enabled, body.reason, session.user_id],
        );
        if (inserted.rowCount === 1) break;
        // A concurrent first state committed between the read and the insert: read it locked.
        if (attempt > 0) throw new ConflictError("state changed", "state_unchanged");
      }
      await appendAudit(db, {
        userId: session.user_id,
        orgId: session.org_id,
        action: body.enabled ? "rule.enable" : "rule.disable",
        targetId: ruleId,
        outcome: "ok",
        sourceIp: ctx.sourceIp,
        correlationId: ctx.correlationId,
      });
      const answer = await readRule(db, session.org_id, ruleId);
      if (!answer) throw new Error("unreachable: the rule was read in this transaction");
      return answer;
    });
  }

  /** `GET /v1/suppressions`: the org's suppressions, `(created_at, suppression_id)` descending,
   *  by `rule_id` and `state`; a filter its schema refuses is a 400. */
  async function listSuppressions(
    query: unknown,
    ctx: RequestContext,
  ): Promise<Page<SuppressionObject>> {
    const session = sessionOf(ctx);
    const q = (query ?? {}) as Record<string, unknown>;
    const ruleId = single(q.rule_id);
    if (ruleId !== undefined && !RULE_ID.test(ruleId)) {
      throw new BadRequestError("malformed rule_id");
    }
    const state = single(q.state);
    if (state !== undefined && !(SUPPRESSION_STATES as readonly string[]).includes(state)) {
      throw new BadRequestError("malformed state");
    }
    const limit = clampLimit(q.limit);
    const rawCursor = single(q.cursor);
    const cur = rawCursor === undefined ? null : decodeCursor(rawCursor);
    const args: unknown[] = [session.org_id];
    const where = ["x.org_id = $1"];
    if (ruleId !== undefined) {
      args.push(ruleId);
      where.push(`x.rule_id = $${args.length}`);
    }
    if (state === "active") where.push("x.revoked_at IS NULL AND x.expires_at > now()");
    if (state === "expired") where.push("x.revoked_at IS NULL AND x.expires_at <= now()");
    if (state === "revoked") where.push("x.revoked_at IS NOT NULL");
    if (cur) {
      args.push(cur.t, cur.id);
      where.push(before("x.created_at", "x.suppression_id", args.length - 1));
    }
    args.push(limit + 1);
    const r = await fromStore(() =>
      rawPool.query<SuppressionRow>(
        `${SUPPRESSION_SELECT}
          WHERE ${where.join(" AND ")}
          ORDER BY x.created_at DESC, x.suppression_id DESC
          LIMIT $${args.length}`,
        args,
      ),
    );
    const rows = r.rows.slice(0, limit);
    const last = rows.at(-1);
    return {
      items: rows.map((row) => suppressionObject(row, session.role)),
      next_cursor:
        r.rows.length > limit && last ? encodeCursor(last.micros, last.suppression_id) : null,
    };
  }

  /** `GET /v1/suppressions/:id`: one suppression of the org, else 404. */
  async function getSuppression(id: string, ctx: RequestContext): Promise<SuppressionObject> {
    const session = sessionOf(ctx);
    const s = await readSuppression(rawPool, session.org_id, id, session.role);
    if (!s) throw new NotFoundError();
    return s;
  }

  /**
   * `POST /v1/suppressions` (§Operational §4): in one transaction, the rule in the catalog and
   * loaded (`400 unknown_rule`), each condition of its class (`400 condition_not_applicable`), an
   * `agent_id` an agent of the org (`400 unknown_agent`), fewer than 500 active suppressions in
   * the org (`409 suppression_limit`), the insert, its expiry `days` after the database's
   * present, and `suppression.create`. The transaction is serializable, so that two creations of
   * the org cannot both pass the count; one a concurrent creation made fail runs again, three
   * times in all, then answers 503 (SPEC-031 Amendment 2026-12-16: a runtime role takes no
   * advisory lock, SPEC-023 Amendment 2026-10-25).
   */
  async function createSuppression(
    body: z.infer<typeof SuppressionBody>,
    ctx: RequestContext,
  ): Promise<SuppressionObject> {
    const session = sessionOf(ctx);
    const fields = CONDITION_KEYS.filter((key) => body.conditions[key] !== undefined);
    for (let attempt = 1; ; attempt++) {
      try {
        return await inTransaction(pool, async (db) => {
          await db.query("SET TRANSACTION ISOLATION LEVEL SERIALIZABLE");
          const rule = await db.query<{ class_uid: number; loaded: boolean }>(
            "SELECT class_uid, loaded FROM ingest.detection_rules WHERE rule_id = $1",
            [body.rule_id],
          );
          const catalogued = rule.rows[0];
          if (!catalogued?.loaded) throw new BadRequestError("unknown rule", "unknown_rule");
          if (fields.some((key) => !conditionApplies(key, catalogued.class_uid))) {
            throw new BadRequestError("condition not applicable", "condition_not_applicable");
          }
          const agentId = body.conditions.agent_id;
          if (agentId !== undefined) {
            const agent = await db.query(
              "SELECT 1 FROM ingest.agents WHERE agent_id = $1 AND org_id = $2",
              [agentId, session.org_id],
            );
            if (agent.rows.length === 0)
              throw new BadRequestError("unknown agent", "unknown_agent");
          }
          const active = await db.query<{ n: number }>(
            `SELECT count(*)::int AS n FROM ingest.alert_suppressions
              WHERE org_id = $1 AND revoked_at IS NULL AND expires_at > now()`,
            [session.org_id],
          );
          if ((active.rows[0]?.n ?? 0) >= ACTIVE_SUPPRESSIONS_LIMIT) {
            throw new ConflictError("too many active suppressions", "suppression_limit");
          }
          const id = globalThis.crypto.randomUUID();
          const c = body.conditions;
          const inserted = await db.query<{ expires_at: Date }>(
            `INSERT INTO ingest.alert_suppressions
               (suppression_id, org_id, rule_id, agent_id, image, parent_image, src_ip, dst_ip,
                user_name, reason, created_by, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7::cidr, $8::cidr, $9, $10, $11,
                     now() + make_interval(days => $12))
             RETURNING expires_at`,
            [
              id,
              session.org_id,
              body.rule_id,
              c.agent_id ?? null,
              c.image ?? null,
              c.parent_image ?? null,
              c.src_ip ?? null,
              c.dst_ip ?? null,
              c.user_name ?? null,
              body.reason,
              session.user_id,
              body.days,
            ],
          );
          const expiresAt = inserted.rows[0]?.expires_at as Date;
          await appendAudit(db, {
            userId: session.user_id,
            orgId: session.org_id,
            action: "suppression.create",
            targetId: id,
            outcome: "ok",
            sourceIp: ctx.sourceIp,
            correlationId: ctx.correlationId,
            detail: {
              rule_id: body.rule_id,
              fields: [...fields].sort().join(","),
              expires_at: expiresAt.toISOString(),
            },
          });
          const answer = await readSuppression(db, session.org_id, id, session.role);
          if (!answer) throw new Error("unreachable: the suppression was inserted here");
          return answer;
        });
      } catch (err) {
        if (serializationFailure(err) && attempt < CREATE_ATTEMPTS) continue;
        throw err;
      }
    }
  }

  /** An active suppression of the org, locked for its change; 404 for none, `409
   *  suppression_inactive` for an expired or revoked one, by the database's clock. */
  async function lockActive(
    db: PoolClient,
    orgId: string,
    id: string,
    days?: number,
  ): Promise<{ rule_id: string; expires_at: Date; out_of_range: boolean }> {
    const r = await db.query<{
      rule_id: string;
      expires_at: Date;
      active: boolean;
      out_of_range: boolean;
    }>(
      `SELECT rule_id, expires_at,
              revoked_at IS NULL AND expires_at > now() AS active,
              now() + make_interval(days => $3) > created_at + interval '90 days' AS out_of_range
         FROM ingest.alert_suppressions
        WHERE suppression_id = $1 AND org_id = $2 FOR UPDATE`,
      [id, orgId, days ?? 0],
    );
    const row = r.rows[0];
    if (!row) throw new NotFoundError();
    if (!row.active) throw new ConflictError("suppression inactive", "suppression_inactive");
    return row;
  }

  /** `POST /v1/suppressions/:id/expiry`: the new expiry `days` after the database's present, no
   *  later than 90 days after the creation (`400 expiry_out_of_range`), and its
   *  `suppression.expiry.change` row `{ from, to }`. */
  async function changeExpiry(
    id: string,
    body: z.infer<typeof ExpiryBody>,
    ctx: RequestContext,
  ): Promise<SuppressionObject> {
    const session = sessionOf(ctx);
    return inTransaction(pool, async (db) => {
      const row = await lockActive(db, session.org_id, id, body.days);
      if (row.out_of_range) {
        throw new BadRequestError("expiry out of range", "expiry_out_of_range");
      }
      const updated = await db.query<{ expires_at: Date }>(
        `UPDATE ingest.alert_suppressions SET expires_at = now() + make_interval(days => $3)
          WHERE suppression_id = $1 AND org_id = $2
          RETURNING expires_at`,
        [id, session.org_id, body.days],
      );
      await appendAudit(db, {
        userId: session.user_id,
        orgId: session.org_id,
        action: "suppression.expiry.change",
        targetId: id,
        outcome: "ok",
        sourceIp: ctx.sourceIp,
        correlationId: ctx.correlationId,
        detail: {
          from: row.expires_at.toISOString(),
          to: (updated.rows[0]?.expires_at as Date).toISOString(),
        },
      });
      const answer = await readSuppression(db, session.org_id, id, session.role);
      if (!answer) throw new Error("unreachable: the suppression was locked in this transaction");
      return answer;
    });
  }

  /** `POST /v1/suppressions/:id/revoke`: `revoked_at` at the database's time, once, and its
   *  `suppression.revoke` row. */
  async function revokeSuppression(id: string, ctx: RequestContext): Promise<void> {
    const session = sessionOf(ctx);
    await inTransaction(pool, async (db) => {
      const row = await lockActive(db, session.org_id, id);
      await db.query(
        `UPDATE ingest.alert_suppressions SET revoked_at = now(), revoked_by = $3
          WHERE suppression_id = $1 AND org_id = $2`,
        [id, session.org_id, session.user_id],
      );
      await appendAudit(db, {
        userId: session.user_id,
        orgId: session.org_id,
        action: "suppression.revoke",
        targetId: id,
        outcome: "ok",
        sourceIp: ctx.sourceIp,
        correlationId: ctx.correlationId,
        detail: { rule_id: row.rule_id },
      });
    });
  }

  /**
   * `GET /v1/alerts/:id` (§Data contracts §5): the alert as the list answers it, with its agent,
   * its source events, its matched attributes and its suppression. For an alert of a rule of
   * class 3002 and an admin's or an analyst's session, the user name of the logon event it cites,
   * read from `cges_events` by the org and the event's id, `FINAL`, as the drill reads its events
   * (ADR-0015's Amendment 2026-12-15); `null` once the event is no longer kept. A viewer reads
   * `withheld: ["user_name"]` instead, and the SID in `match_fields.user_uid`.
   */
  async function getAlertDetail(id: string, ctx: RequestContext): Promise<AlertDetail> {
    const session = sessionOf(ctx);
    const r = await fromStore(() =>
      rawPool.query<
        AlertRow & {
          agent_id: string;
          match_fields: Record<string, string> | null;
          class_uid: number | null;
        }
      >(
        `SELECT ${ALERT_COLS}, agent_id, match_fields,
                (SELECT r.class_uid FROM ingest.detection_rules r
                  WHERE r.rule_id = alerts.rule_id) AS class_uid
           FROM ingest.alerts WHERE alert_id = $1 AND org_id = $2`,
        [id, session.org_id],
      ),
    );
    const row = r.rows[0];
    if (!row) throw new NotFoundError();
    const logon = row.class_uid === 3002;
    const viewer = session.role === "viewer";
    let userName: string | null = null;
    const eventId = row.source_events[0];
    if (logon && !viewer && eventId !== undefined) {
      const rs = await fromStore(() =>
        ch.query({
          query: `
            SELECT user_name
            FROM cges_events FINAL
            WHERE org_id = {org:String}
              AND class_uid = 3002
              AND toString(event_id) = {id:String}
            LIMIT 1
          `,
          query_params: { org: session.org_id, id: eventId },
          format: "JSONEachRow",
          clickhouse_settings: FINAL_EXCEPTION_AS_ROW,
        }),
      );
      const rows = await fromStore(() => clickHouseRows<{ user_name: string }>(rs));
      const name = rows[0]?.user_name;
      userName = name === undefined || name === "" ? null : name;
    }
    const suppression =
      row.suppression_id === null
        ? null
        : await readSuppression(rawPool, session.org_id, row.suppression_id, session.role);
    return {
      ...mapAlert(row),
      agent_id: row.agent_id,
      source_events: row.source_events,
      match_fields: row.match_fields,
      user_name: userName,
      withheld: logon && viewer ? ["user_name"] : [],
      suppression,
    };
  }

  /**
   * `GET /v1/detection-history` (§Data contracts §4), an admin's: the filters checked first (400,
   * no row), then the `audit.read` row written and committed, then the page read; if the row
   * cannot be written, 503 and nothing read.
   */
  async function readDetectionHistory(
    query: unknown,
    ctx: RequestContext,
  ): Promise<Page<DetectionHistoryItem>> {
    const session = sessionOf(ctx);
    const q = (query ?? {}) as Record<string, unknown>;
    const objectKind = single(q.object_kind);
    if (objectKind !== undefined && objectKind !== "rule" && objectKind !== "suppression") {
      throw new BadRequestError("malformed object_kind");
    }
    const objectId = historyObjectId(single(q.object_id));
    const times: Record<"since" | "until", string | undefined> = {
      since: single(q.since),
      until: single(q.until),
    };
    for (const value of Object.values(times)) {
      if (value !== undefined && !isoTime.safeParse(value).success) {
        throw new BadRequestError("malformed time");
      }
    }
    const limit = clampLimit(q.limit);
    const rawCursor = single(q.cursor);
    const cursor = rawCursor === undefined ? undefined : decodeHistoryCursor(rawCursor);

    const filters: Record<string, string> = { view: "detection_history" };
    if (objectKind !== undefined) filters.object_kind = objectKind;
    if (objectId !== undefined) filters.object_id = objectId;
    if (times.since !== undefined) filters.since = times.since;
    if (times.until !== undefined) filters.until = times.until;
    await appendAudit(pool, {
      userId: session.user_id,
      orgId: session.org_id,
      action: "audit.read",
      outcome: "ok",
      sourceIp: ctx.sourceIp,
      correlationId: ctx.correlationId,
      detail: filters,
    });

    const args: unknown[] = [session.org_id];
    const where = ["h.org_id = $1"];
    const add = (sql: (n: number) => string, value: unknown) => {
      args.push(value);
      where.push(sql(args.length));
    };
    if (objectKind !== undefined) add((n) => `h.object_kind = $${n}`, objectKind);
    if (objectId !== undefined) add((n) => `h.object_id = $${n}`, objectId);
    if (times.since !== undefined) add((n) => `h.changed_at >= $${n}::timestamptz`, times.since);
    if (times.until !== undefined) add((n) => `h.changed_at < $${n}::timestamptz`, times.until);
    if (cursor !== undefined) add((n) => `h.history_id < $${n}::bigint`, cursor);
    args.push(limit + 1);
    const r = await fromStore(() =>
      rawPool.query<Omit<DetectionHistoryItem, "changed_at"> & { changed_at: Date }>(
        `SELECT h.history_id::text AS history_id, h.object_kind, h.object_id, h.field,
                h.old_value, h.new_value, h.reason, h.changed_at, h.changed_by_role
           FROM ingest.detection_control_history h
          WHERE ${where.join(" AND ")}
          ORDER BY h.history_id DESC
          LIMIT $${args.length}`,
        args,
      ),
    );
    const rows = r.rows.slice(0, limit);
    const last = rows.at(-1);
    return {
      items: rows.map((row) => ({ ...row, changed_at: row.changed_at.toISOString() })),
      next_cursor:
        r.rows.length > limit && last
          ? Buffer.from(JSON.stringify({ id: last.history_id })).toString("base64url")
          : null,
    };
  }

  return {
    listRules,
    getRule,
    setRuleState,
    listSuppressions,
    getSuppression,
    createSuppression,
    changeExpiry,
    revokeSuppression,
    getAlertDetail,
    readDetectionHistory,
  };
}

export type DetectionService = ReturnType<typeof createDetectionService>;
