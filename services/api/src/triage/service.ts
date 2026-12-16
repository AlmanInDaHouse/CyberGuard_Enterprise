import type { Pool, PoolClient } from "pg";
import { z } from "zod";
import { appendAudit } from "../auth/audit.js";
import type { RequestContext } from "../auth/service.js";
import { ASSIGNABLE_SQL } from "../auth/users-list.js";
import { BadRequestError, ConflictError, NotFoundError, StoreUnavailableError } from "../errors.js";
import { REVISION_SQL, getIncidentDetail, readAlert } from "../read/queries.js";
import type { IncidentDetail, Page, ResolvedAlert } from "../read/types.js";
import { asStore, fromStore, inTransaction } from "../stores.js";

/**
 * SPEC-026 §Operational §6 and §Data contracts §3, *Triage* — an incident's status and assignee,
 * an alert's status, and the read of their history.
 *
 * Each change is one transaction: the row is read under `FOR UPDATE` by its id and the session's
 * org (absent: 404), its `revision` compared with the one the request sends (another: 409
 * `incident_changed` or `alert_changed`), the change checked (§6's transitions, the assignee),
 * the row updated with `updated_at = now()`, and the `audit_log` row appended; a failure of that
 * row rolls the change back and answers 503. Ingest's trigger writes the history row in the same
 * transaction (§Data contracts §1). The answer is read inside it, so that it is the state the
 * change left.
 */

export const INCIDENT_STATUSES = [
  "open",
  "acknowledged",
  "investigating",
  "contained",
  "resolved",
  "false_positive",
] as const;
export const ALERT_STATUSES = ["new", "acknowledged", "resolved", "false_positive"] as const;

/** A `revision` as a read answers it: the decimal count of microseconds since 1970. */
const revision = z.string().regex(/^[0-9]{1,19}$/);

const userId = z
  .string()
  .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i)
  .transform((s) => s.toLowerCase());

export const IncidentStatusBody = z
  .object({ status: z.enum(INCIDENT_STATUSES), revision })
  .strict();
export const AssigneeBody = z.object({ user_id: userId.nullable(), revision }).strict();
export const AlertStatusBody = z.object({ status: z.enum(ALERT_STATUSES), revision }).strict();

/** §6: from an open status to any other of the six; from a closed one, to `open` alone. */
export function incidentTransitionAllowed(from: string, to: string): boolean {
  if (from === to) return false;
  if (from === "resolved" || from === "false_positive") return to === "open";
  return (INCIDENT_STATUSES as readonly string[]).includes(to);
}

/** §6: from `new` to any other of the four; from `acknowledged` to a closed one; none from a
 *  closed one. */
export function alertTransitionAllowed(from: string, to: string): boolean {
  if (from === "new") return to === "acknowledged" || to === "resolved" || to === "false_positive";
  if (from === "acknowledged") return to === "resolved" || to === "false_positive";
  return false;
}

function sessionOf(ctx: RequestContext) {
  if (!ctx.session) throw new Error("unreachable: requireSession populates the session");
  return ctx.session;
}

function sameRevision(row: string, sent: string): boolean {
  return BigInt(row) === BigInt(sent);
}

/** The constraint of a unique violation, seen through the store view; null for any other
 *  failure. */
function violatedConstraint(err: unknown): string | null {
  if (!(err instanceof StoreUnavailableError)) return null;
  const cause = err.cause as { code?: unknown; constraint?: unknown } | undefined;
  return cause?.code === "23505" && typeof cause.constraint === "string" ? cause.constraint : null;
}

interface LockedIncident {
  status: string;
  assigned_to: string | null;
  revision: string;
}

async function lockIncident(
  db: PoolClient,
  orgId: string,
  id: string,
  sent: string,
): Promise<LockedIncident> {
  const r = await db.query<LockedIncident>(
    `SELECT status, assigned_to, ${REVISION_SQL} AS revision
       FROM ingest.incidents WHERE incident_id = $1 AND org_id = $2 FOR UPDATE`,
    [id, orgId],
  );
  const row = r.rows[0];
  if (!row) throw new NotFoundError();
  if (!sameRevision(row.revision, sent)) {
    throw new ConflictError("incident changed", "incident_changed");
  }
  return row;
}

async function detailIn(db: PoolClient, orgId: string, id: string): Promise<IncidentDetail> {
  const detail = await getIncidentDetail(db, orgId, id);
  if (!detail) throw new Error("unreachable: the incident was locked in this transaction");
  return detail;
}

export function createTriageService(rawPool: Pool) {
  const pool = asStore(rawPool);

  return {
    /** `POST /v1/incidents/:id/status`. A reopening that meets an open incident of the same
     *  key is refused by the open key's index (§7): 409 `incident_superseded`. */
    async changeIncidentStatus(
      id: string,
      body: z.infer<typeof IncidentStatusBody>,
      ctx: RequestContext,
    ): Promise<IncidentDetail> {
      const session = sessionOf(ctx);
      return inTransaction(pool, async (db) => {
        const row = await lockIncident(db, session.org_id, id, body.revision);
        if (!incidentTransitionAllowed(row.status, body.status)) {
          throw new ConflictError("transition refused", "transition_refused");
        }
        try {
          await db.query(
            `UPDATE ingest.incidents SET status = $3, updated_at = now()
              WHERE incident_id = $1 AND org_id = $2`,
            [id, session.org_id, body.status],
          );
        } catch (err) {
          if (violatedConstraint(err) === "incidents_open_grouping_key_unique") {
            throw new ConflictError("an open incident holds the key", "incident_superseded");
          }
          throw err;
        }
        await appendAudit(db, {
          userId: session.user_id,
          orgId: session.org_id,
          action: "incident.status.change",
          targetId: id,
          outcome: "ok",
          sourceIp: ctx.sourceIp,
          correlationId: ctx.correlationId,
          detail: { from: row.status, to: body.status },
        });
        return detailIn(db, session.org_id, id);
      });
    },

    /** `POST /v1/incidents/:id/assignee`: a user `ASSIGNABLE_SQL` admits, checked under
     *  `FOR SHARE` in the write's transaction, or `null`; anything else is 400
     *  `invalid_assignee`. */
    async assignIncident(
      id: string,
      body: z.infer<typeof AssigneeBody>,
      ctx: RequestContext,
    ): Promise<IncidentDetail> {
      const session = sessionOf(ctx);
      return inTransaction(pool, async (db) => {
        const row = await lockIncident(db, session.org_id, id, body.revision);
        if (body.user_id !== null) {
          const user = await db.query(
            `SELECT 1 FROM users u
              WHERE u.user_id = $1 AND u.org_id = $2 AND ${ASSIGNABLE_SQL}
                FOR SHARE OF u`,
            [body.user_id, session.org_id],
          );
          if (user.rows.length === 0) {
            throw new BadRequestError("invalid assignee", "invalid_assignee");
          }
        }
        await db.query(
          `UPDATE ingest.incidents SET assigned_to = $3, updated_at = now()
            WHERE incident_id = $1 AND org_id = $2`,
          [id, session.org_id, body.user_id],
        );
        await appendAudit(db, {
          userId: session.user_id,
          orgId: session.org_id,
          action: "incident.assign",
          targetId: id,
          outcome: "ok",
          sourceIp: ctx.sourceIp,
          correlationId: ctx.correlationId,
          detail: { from: row.assigned_to ?? "", to: body.user_id ?? "" },
        });
        return detailIn(db, session.org_id, id);
      });
    },

    /** `POST /v1/alerts/:id/status`. */
    async changeAlertStatus(
      id: string,
      body: z.infer<typeof AlertStatusBody>,
      ctx: RequestContext,
    ): Promise<ResolvedAlert> {
      const session = sessionOf(ctx);
      return inTransaction(pool, async (db) => {
        const r = await db.query<{ status: string; revision: string }>(
          `SELECT status, ${REVISION_SQL} AS revision
             FROM ingest.alerts WHERE alert_id = $1 AND org_id = $2 FOR UPDATE`,
          [id, session.org_id],
        );
        const row = r.rows[0];
        if (!row) throw new NotFoundError();
        if (!sameRevision(row.revision, body.revision)) {
          throw new ConflictError("alert changed", "alert_changed");
        }
        if (!alertTransitionAllowed(row.status, body.status)) {
          throw new ConflictError("transition refused", "transition_refused");
        }
        await db.query(
          `UPDATE ingest.alerts SET status = $3, updated_at = now()
            WHERE alert_id = $1 AND org_id = $2`,
          [id, session.org_id, body.status],
        );
        await appendAudit(db, {
          userId: session.user_id,
          orgId: session.org_id,
          action: "alert.status.change",
          targetId: id,
          outcome: "ok",
          sourceIp: ctx.sourceIp,
          correlationId: ctx.correlationId,
          detail: { from: row.status, to: body.status },
        });
        const alert = await readAlert(db, session.org_id, id);
        if (!alert) throw new Error("unreachable: the alert was locked in this transaction");
        return alert;
      });
    },

    readTriageHistory,
    readAuditLog,
  };

  /**
   * `GET /v1/audit-log` (§Operational §8), the audit view: the filters checked first (400, no
   * row), then the `audit.read` row written and committed, then the page read, which can include
   * that row; if the row cannot be written, 503 and nothing read. `user_email` is read from
   * `users` when the page is built.
   */
  async function readAuditLog(query: unknown, ctx: RequestContext): Promise<Page<AuditLogItem>> {
    const session = sessionOf(ctx);
    const q = parseAuditLogQuery(query);
    const filters: Record<string, string> = { view: "audit_log" };
    for (const key of ["action", "user_id", "outcome", "since", "until"] as const) {
      const value = q[key];
      if (value !== undefined) filters[key] = value;
    }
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
    const where = ["l.org_id = $1"];
    const add = (sql: (n: number) => string, value: unknown) => {
      args.push(value);
      where.push(sql(args.length));
    };
    if (q.action !== undefined) add((n) => `l.action = $${n}`, q.action);
    if (q.user_id !== undefined) add((n) => `l.user_id = $${n}::uuid`, q.user_id);
    if (q.outcome !== undefined) add((n) => `l.outcome = $${n}`, q.outcome);
    if (q.since !== undefined) add((n) => `l.occurred_at >= $${n}::timestamptz`, q.since);
    if (q.until !== undefined) add((n) => `l.occurred_at < $${n}::timestamptz`, q.until);
    if (q.cursor !== undefined) add((n) => `l.id < $${n}::bigint`, q.cursor);
    args.push(q.limit + 1);
    const r = await fromStore(() =>
      rawPool.query<AuditLogRow>(
        `SELECT l.id::text AS id, l.occurred_at, l.user_id::text AS user_id, u.email AS user_email,
                l.action, l.target_id, l.outcome, host(l.source_ip) AS source_ip,
                l.correlation_id::text AS correlation_id, l.detail
           FROM audit_log l
           LEFT JOIN users u ON u.user_id = l.user_id AND u.org_id = l.org_id
          WHERE ${where.join(" AND ")}
          ORDER BY l.id DESC
          LIMIT $${args.length}`,
        args,
      ),
    );
    const rows = r.rows.slice(0, q.limit);
    const last = rows.at(-1);
    return {
      items: rows.map((row) => ({ ...row, occurred_at: row.occurred_at.toISOString() })),
      next_cursor:
        r.rows.length > q.limit && last
          ? Buffer.from(JSON.stringify({ log: last.id })).toString("base64url")
          : null,
    };
  }

  /**
   * `GET /v1/triage-history` (§Operational §8): the filters checked first (400, no row), then
   * the `audit.read` row written and committed, then the page read; if the row cannot be
   * written, 503 and nothing read. The emails are read from `users` when the page is built.
   */
  async function readTriageHistory(
    query: unknown,
    ctx: RequestContext,
  ): Promise<Page<HistoryItem>> {
    const session = sessionOf(ctx);
    const q = parseHistoryQuery(query);
    const filters: Record<string, string> = { view: "triage_history" };
    for (const key of ["object_kind", "object_id", "since", "until"] as const) {
      const value = q[key];
      if (value !== undefined) filters[key] = value;
    }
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
    if (q.object_kind !== undefined) add((n) => `h.object_kind = $${n}`, q.object_kind);
    if (q.object_id !== undefined) add((n) => `h.object_id = $${n}::uuid`, q.object_id);
    if (q.since !== undefined) add((n) => `h.changed_at >= $${n}::timestamptz`, q.since);
    if (q.until !== undefined) add((n) => `h.changed_at < $${n}::timestamptz`, q.until);
    if (q.cursor !== undefined) add((n) => `h.history_id < $${n}::bigint`, q.cursor);
    args.push(q.limit + 1);
    const r = await fromStore(() =>
      rawPool.query<HistoryRow>(
        `SELECT h.history_id::text AS history_id, h.object_kind, h.object_id, h.field,
                h.old_value, h.new_value, h.changed_at, h.changed_by_role,
                CASE WHEN h.field = 'assigned_to' THEN
                  (SELECT u.email FROM users u
                    WHERE u.user_id::text = h.old_value AND u.org_id = h.org_id) END AS old_email,
                CASE WHEN h.field = 'assigned_to' THEN
                  (SELECT u.email FROM users u
                    WHERE u.user_id::text = h.new_value AND u.org_id = h.org_id) END AS new_email
           FROM ingest.triage_history h
          WHERE ${where.join(" AND ")}
          ORDER BY h.history_id DESC
          LIMIT $${args.length}`,
        args,
      ),
    );
    const rows = r.rows.slice(0, q.limit);
    const last = rows.at(-1);
    return {
      items: rows.map((row) => ({ ...row, changed_at: row.changed_at.toISOString() })),
      next_cursor:
        r.rows.length > q.limit && last
          ? Buffer.from(JSON.stringify({ id: last.history_id })).toString("base64url")
          : null,
    };
  }
}

export type TriageService = ReturnType<typeof createTriageService>;

interface HistoryRow {
  history_id: string;
  object_kind: string;
  object_id: string;
  field: string;
  old_value: string | null;
  new_value: string | null;
  changed_at: Date;
  changed_by_role: string;
  old_email: string | null;
  new_email: string | null;
}

export type HistoryItem = Omit<HistoryRow, "changed_at"> & { changed_at: string };

interface AuditLogRow {
  id: string;
  occurred_at: Date;
  user_id: string | null;
  user_email: string | null;
  action: string;
  target_id: string | null;
  outcome: string;
  source_ip: string | null;
  correlation_id: string | null;
  detail: Record<string, string> | null;
}

export type AuditLogItem = Omit<AuditLogRow, "occurred_at"> & { occurred_at: string };

const MAX_LIMIT = 200;
const DEFAULT_LIMIT = 50;

/** Whether the date and time of an ISO 8601 text name a real instant from the year 1: a day
 *  its month has, an hour, minute and second in range. `Date.parse` alone rolls 30 February
 *  over to March, which Postgres refuses after the `audit.read` row was written. */
function realTime(s: string): boolean {
  const [y, mo, d, h, mi, se] = [0, 5, 8, 11, 14, 17].map((at) =>
    Number(s.slice(at, at + (at === 0 ? 4 : 2))),
  ) as [number, number, number, number, number, number];
  const t = new Date(Date.UTC(y, mo - 1, d, h, mi, se));
  if (y < 100) t.setUTCFullYear(y);
  return (
    y >= 1 &&
    t.getUTCFullYear() === y &&
    t.getUTCMonth() === mo - 1 &&
    t.getUTCDate() === d &&
    t.getUTCHours() === h &&
    t.getUTCMinutes() === mi &&
    t.getUTCSeconds() === se
  );
}

/** A time as ISO 8601 writes it, with its offset, naming a real instant. */
export const isoTime = z
  .string()
  .regex(
    /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?(Z|[+-][0-9]{2}:[0-9]{2})$/,
  )
  .refine((s) => !Number.isNaN(Date.parse(s)) && realTime(s));

const BIGINT_MAX = 9223372036854775807n;

const HistoryQuery = z.object({
  object_kind: z.enum(["incident", "alert"]).optional(),
  object_id: userId.optional(),
  since: isoTime.optional(),
  until: isoTime.optional(),
  limit: z.unknown().optional(),
  cursor: z.string().optional(),
});

interface ParsedHistoryQuery {
  object_kind?: string;
  object_id?: string;
  since?: string;
  until?: string;
  limit: number;
  cursor?: string;
}

/** The history's query: a filter or a cursor its schema refuses is a 400 before any store is
 *  read; `limit` reads as the other lists read it (default 50, at most 200). A parameter the
 *  route does not name is ignored, as the other lists ignore it. */
function parseHistoryQuery(raw: unknown): ParsedHistoryQuery {
  const parsed = HistoryQuery.safeParse(raw ?? {});
  if (!parsed.success) throw new BadRequestError("malformed triage-history query");
  const { limit, cursor, ...filters } = parsed.data;
  const n = Number(limit);
  const out: ParsedHistoryQuery = {
    ...filters,
    limit: Number.isFinite(n) && n > 0 ? Math.min(Math.floor(n), MAX_LIMIT) : DEFAULT_LIMIT,
  };
  if (cursor !== undefined) out.cursor = decodeHistoryCursor(cursor);
  return out;
}

export function decodeHistoryCursor(raw: string): string {
  let value: unknown;
  try {
    value = JSON.parse(Buffer.from(raw, "base64url").toString());
  } catch {
    throw new BadRequestError("cursor does not decode");
  }
  const id = (value as { id?: unknown } | null)?.id;
  // An id the history can hold: a bigint, which a wider number would overflow in Postgres.
  if (typeof id !== "string" || !/^[0-9]{1,19}$/.test(id) || BigInt(id) > BIGINT_MAX) {
    throw new BadRequestError("malformed cursor");
  }
  return id;
}

/** The audit log's query (§Data contracts §3, *The audit view*): an action as the vocabulary
 *  writes one (lower case, digits, `_` and `.`, up to 64), a user id, an outcome, a time range. */
const AuditLogQuery = z.object({
  action: z
    .string()
    .regex(/^[a-z0-9_.]{1,64}$/)
    .optional(),
  user_id: userId.optional(),
  outcome: z.enum(["ok", "denied", "error"]).optional(),
  since: isoTime.optional(),
  until: isoTime.optional(),
  limit: z.unknown().optional(),
  cursor: z.string().optional(),
});

interface ParsedAuditLogQuery {
  action?: string;
  user_id?: string;
  outcome?: string;
  since?: string;
  until?: string;
  limit: number;
  cursor?: string;
}

/** The audit log's query: a filter or a cursor its schema refuses is a 400 before any store is
 *  read; `limit` reads as the other lists read it. A parameter the route does not name is
 *  ignored. Its cursor is its own, `{ log }`: the history's is refused. */
function parseAuditLogQuery(raw: unknown): ParsedAuditLogQuery {
  const parsed = AuditLogQuery.safeParse(raw ?? {});
  if (!parsed.success) throw new BadRequestError("malformed audit-log query");
  const { limit, cursor, ...filters } = parsed.data;
  const n = Number(limit);
  const out: ParsedAuditLogQuery = {
    ...filters,
    limit: Number.isFinite(n) && n > 0 ? Math.min(Math.floor(n), MAX_LIMIT) : DEFAULT_LIMIT,
  };
  if (cursor !== undefined) {
    let value: unknown;
    try {
      value = JSON.parse(Buffer.from(cursor, "base64url").toString());
    } catch {
      throw new BadRequestError("cursor does not decode");
    }
    const id = (value as { log?: unknown } | null)?.log;
    if (typeof id !== "string" || !/^[0-9]{1,19}$/.test(id) || BigInt(id) > BIGINT_MAX) {
      throw new BadRequestError("malformed cursor");
    }
    out.cursor = id;
  }
  return out;
}
