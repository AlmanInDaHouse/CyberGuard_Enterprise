import type pg from "pg";
import type { NotifyConfig } from "../notify/index.js";
import {
  SUMMARY_PARTS,
  type SummaryPart,
  type SummarySection,
  notifySilenceSummary,
} from "../notify/summary.js";
import { ALWAYS_ON, inTransaction, isoOf, lockAgents } from "./sql.js";

// SPEC-036 Amendment 2026-12-25 §4 — the daily summary: once a day, from 06:00 UTC by the database's
// clock, one email for each org that has a silence to list. It is how a silence that raises no alert
// is told of. A silence is an agent and the exact `last_seen` it began at, as in ./scan.ts, and each
// part marks on the agent's row the one it last listed.

/** The hour of the day, in UTC, from which a day's summary is due. */
const DUE_FROM = "06:00";
/** The lines a part lists at most. */
const MAX_LINES = 50;

/** The database's present, as a UTC date and time without a zone. */
const UTC_NOW = "(now() AT TIME ZONE 'UTC')";

/** The column of `agents` where each part marks the silence it last listed. */
const MARKS: Record<SummaryPart, string> = {
  silent: "summary_silent_since",
  announced: "summary_announced_since",
  unheard: "summary_unheard_since",
};

/**
 * What puts an agent `a` in each part. A `stop` is a goodbye, and has its own alert: only the third
 * part lists it.
 */
const HOLDS: Record<SummaryPart, string> = {
  silent: `a.leaving IS NULL AND NOT ${ALWAYS_ON} AND a.last_seen <= now() - interval '1 hour'`,
  announced: `a.leaving IN ('shutdown', 'suspend') AND ${ALWAYS_ON}
              AND a.last_seen <= now() - interval '1 hour'`,
  unheard: "a.last_seen <= now() - interval '7 days'",
};

/** An org whose summary of the day has not been looked at. */
export interface DueSummary {
  org_id: string;
  /** The day, YYYY-MM-DD: the database's, in UTC. */
  day: string;
}

/** The orgs whose summary is due: none before the hour, nor once the day's row is there. */
export async function dueSummaries(pool: pg.Pool): Promise<DueSummary[]> {
  const due = await pool.query<DueSummary>(
    `SELECT DISTINCT a.org_id, ${UTC_NOW}::date::text AS day
       FROM agents a
      WHERE ${UTC_NOW}::time >= time '${DUE_FROM}'
        AND a.revoked_at IS NULL AND a.last_seen IS NOT NULL
        AND NOT EXISTS (SELECT 1 FROM silence_summaries s
                         WHERE s.org_id = a.org_id AND s.day = ${UTC_NOW}::date)
      ORDER BY a.org_id`,
  );
  return due.rows;
}

/**
 * The parts of an org that hold a silence, listed before or not: the most recent first, so that a
 * fresh one is not kept behind a backlog of retired computers.
 */
async function readSections(client: pg.PoolClient, orgId: string): Promise<SummarySection[]> {
  const parts = SUMMARY_PARTS.map((part) => `('${part}', ${HOLDS[part]}, a.${MARKS[part]})`);
  const read = await client.query<SummarySection & { fresh: number }>(
    `WITH held AS (
       SELECT p.part, a.agent_id, a.hostname, a.leaving, a.last_seen,
              p.marked IS NOT DISTINCT FROM a.last_seen AS older
         FROM agents a CROSS JOIN LATERAL (VALUES ${parts.join(", ")}) AS p (part, holds, marked)
        WHERE a.org_id = $1 AND a.revoked_at IS NULL AND a.last_seen IS NOT NULL AND p.holds
     ), placed AS (
       SELECT held.*, row_number() OVER (PARTITION BY part, older
                                             ORDER BY last_seen DESC, agent_id) AS place
         FROM held
     )
     SELECT part, (count(*) FILTER (WHERE older))::int AS older,
            (count(*) FILTER (WHERE NOT older))::int AS fresh,
            COALESCE(json_agg(json_build_object('agentId', agent_id, 'hostname', hostname,
                                                'since', ${isoOf("last_seen")}, 'leaving', leaving)
                              ORDER BY place) FILTER (WHERE NOT older AND place <= ${MAX_LINES}),
                     '[]') AS lines
       FROM placed GROUP BY part`,
    [orgId],
  );
  return SUMMARY_PARTS.flatMap((part) =>
    read.rows
      .filter((row) => row.part === part)
      .map(({ fresh, lines, older }) => ({ part, lines, more: fresh - lines.length, older })),
  );
}

async function writeOutcome(
  client: pg.Pool | pg.PoolClient,
  { org_id, day }: DueSummary,
  outcome: "sent" | "failed" | "nothing",
): Promise<void> {
  await client.query(
    `UPDATE silence_summaries SET outcome = $3, outcome_at = now()
      WHERE org_id = $1 AND day = $2::date`,
    [org_id, day, outcome],
  );
}

/**
 * An org's summary of the day. Its row is committed before the send, so that whoever writes it, and
 * no other, sends, once: an ingest that dies in between sent nothing that day. The silences are
 * marked as listed with the outcome of a send that was accepted; one refused is not tried again, and
 * the next day's summary lists those that go on.
 */
export async function sendSummary(
  pool: pg.Pool,
  notify: NotifyConfig,
  due: DueSummary,
): Promise<void> {
  const sections = await inTransaction(pool, async (client) => {
    const claimed = await client.query(
      "INSERT INTO silence_summaries (org_id, day) VALUES ($1, $2::date) ON CONFLICT DO NOTHING",
      [due.org_id, due.day],
    );
    if (claimed.rowCount === 0) return null;
    const read = await readSections(client, due.org_id);
    const listed = read.some((section) => section.lines.length > 0);
    if (!listed) await writeOutcome(client, due, "nothing");
    return listed ? read : [];
  });
  if (sections === null || sections.length === 0) return;

  if (!(await notifySilenceSummary(notify, { orgId: due.org_id, day: due.day, sections }))) {
    await writeOutcome(pool, due, "failed");
    return;
  }
  await inTransaction(pool, async (client) => {
    await lockAgents(
      client,
      sections.flatMap((section) => section.lines.map((line) => line.agentId)),
    );
    for (const { part, lines } of sections) {
      await client.query(
        `UPDATE agents a SET ${MARKS[part]} = l.since
           FROM unnest($1::uuid[], $2::timestamptz[]) AS l (agent_id, since)
          WHERE a.agent_id = l.agent_id`,
        [lines.map((line) => line.agentId), lines.map((line) => line.since)],
      );
    }
    await writeOutcome(client, due, "sent");
    return true;
  });
}
