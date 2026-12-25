import type { Pool } from "pg";
import type { RequestContext } from "../auth/service.js";
import { NotFoundError } from "../errors.js";
import { fromStore } from "../stores.js";
import { iso, sessionOf } from "./paging.js";

/**
 * SPEC-036 Amendment 2026-12-25 §5 — what the api answers of an agent's silences: its presence now,
 * its last rows of ingest's `agent_silences`, and, for the incident a silence raised, the agents it
 * stands for, which are many when they went silent together. Each time is the database's.
 */

/** Whether an agent is there: heard in the last 5 minutes with no goodbye, or what it said in its
 *  last request, or that it said nothing, or that it was never heard. */
export type Presence = "reporting" | "asleep" | "shut_down" | "stopped" | "silent" | "never";

/** The presence, over a row of `agents`, by the database's clock. */
export const PRESENCE = `CASE WHEN last_seen IS NULL THEN 'never'
                   WHEN leaving = 'suspend' THEN 'asleep'
                   WHEN leaving = 'shutdown' THEN 'shut_down'
                   WHEN leaving = 'stop' THEN 'stopped'
                   WHEN last_seen >= now() - interval '5 minutes' THEN 'reporting'
                   ELSE 'silent' END`;

/** The silences an agent's detail holds, and the most an incident's answer does. */
const AGENT_SILENCES = 20;
const INCIDENT_SILENCES = 200;

/** A row of `agent_silences`: its two ends, how it ended (`null` while it lasts), what the agent had
 *  said, whether an alert of a rule file came before it, and what it raised, if anything. */
export interface SilenceItem {
  silent_since: string;
  resumed_at: string | null;
  ended: string | null;
  leaving: string | null;
  after_alert: boolean;
  alert_id: string | null;
  incident_id: string | null;
}

type SilenceRow = Omit<SilenceItem, "silent_since" | "resumed_at"> & {
  silent_since: Date;
  resumed_at: Date | null;
};

const SILENCE_COLUMNS = `s.silent_since, s.resumed_at, s.ended, s.leaving, s.after_alert, s.alert_id,
              s.incident_id`;

function silenceItem(row: SilenceRow): SilenceItem {
  return {
    silent_since: row.silent_since.toISOString(),
    resumed_at: iso(row.resumed_at),
    ended: row.ended,
    leaving: row.leaving,
    after_alert: row.after_alert,
    alert_id: row.alert_id,
    incident_id: row.incident_id,
  };
}

/** The last silences of an agent of the org, the latest first. */
export async function readAgentSilences(
  pool: Pool,
  orgId: string,
  agentId: string,
): Promise<SilenceItem[]> {
  const r = await fromStore(() =>
    pool.query<SilenceRow>(
      `SELECT ${SILENCE_COLUMNS}
         FROM ingest.agent_silences s
        WHERE s.agent_id = $1 AND s.org_id = $2
        ORDER BY s.silent_since DESC
        LIMIT ${AGENT_SILENCES}`,
      [agentId, orgId],
    ),
  );
  return r.rows.map(silenceItem);
}

/** The agents of a silence's incident: how many there are and how many are still away, and the
 *  first of them, those still away before the others. */
export interface IncidentSilences {
  incident_id: string;
  total: number;
  away: number;
  silences: (SilenceItem & { agent_id: string; hostname: string | null })[];
}

/** `GET /v1/incidents/:id/silences`: 404 for an incident of no org's or another's, and none for an
 *  incident no silence raised. */
export async function readIncidentSilences(
  pool: Pool,
  id: string,
  ctx: RequestContext,
): Promise<IncidentSilences> {
  const r = await fromStore(() =>
    pool.query<
      SilenceRow & { agent_id: string | null; hostname: string | null; total: number; away: number }
    >(
      `SELECT s.agent_id, a.hostname, ${SILENCE_COLUMNS},
              (count(s.agent_id) OVER ())::int AS total,
              (count(s.agent_id) FILTER (WHERE s.resumed_at IS NULL) OVER ())::int AS away
         FROM ingest.incidents i
         LEFT JOIN ingest.agent_silences s ON s.incident_id = i.incident_id AND s.org_id = i.org_id
         LEFT JOIN ingest.agents a ON a.agent_id = s.agent_id AND a.org_id = s.org_id
        WHERE i.incident_id = $1 AND i.org_id = $2
        ORDER BY (s.resumed_at IS NULL) DESC, s.silent_since, s.agent_id
        LIMIT ${INCIDENT_SILENCES}`,
      [id, sessionOf(ctx).org_id],
    ),
  );
  const [first] = r.rows;
  if (!first) throw new NotFoundError();
  return {
    incident_id: id,
    total: first.total,
    away: first.away,
    // An incident no silence raised is one row of nulls.
    silences: r.rows.flatMap((row) =>
      row.agent_id === null
        ? []
        : [{ agent_id: row.agent_id, hostname: row.hostname, ...silenceItem(row) }],
    ),
  };
}
