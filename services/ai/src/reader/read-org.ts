import type { ClickHouseClient } from "@clickhouse/client";
import type pg from "pg";
import type { AiEvent, ReadEvent } from "../filter/index.js";
import { readNewEvents } from "./events.js";
import type { Hostnames } from "./hostnames.js";
import { type Marked, markBatch } from "./marks.js";
import type { FunctionNow, OrgOn } from "./switches.js";

/** What a reading needs of the process. */
export interface ReadDeps {
  pool: pg.Pool;
  ch: ClickHouseClient;
  hostnames: Hostnames;
  now: () => Date;
  /** The filter's, unless a test gives another. */
  readEvent?: (orgId: string, event: AiEvent) => ReadEvent;
  /** Rows a read, the margin behind ClickHouse's clock, and the texts that wait at most. */
  limit?: number;
  settleMs?: number;
  maxWaiting?: number;
}

export interface OrgRead extends Marked {
  /** The org for the next batch, when it follows at once; else `null`: wait for the next look. */
  next: OrgOn | null;
}

/**
 * One batch of an org's events, read and marked (SPEC-039 §Operational §1.1). It moves the cursor
 * only with the marks: a read that fails, or one that ClickHouse cut short, throws and leaves it.
 */
export async function readOrg(deps: ReadDeps, org: OrgOn, fn: FunctionNow): Promise<OrgRead> {
  const batch = await readNewEvents(deps.ch, org.orgId, org.cursor, {
    limit: deps.limit,
    settleMs: deps.settleMs,
  });
  const names = await deps.hostnames.of(batch.events.map((e) => e.agentId));
  for (const e of batch.events) e.event.computer = names.get(e.agentId) ?? null;
  const marked = await markBatch(deps.pool, {
    org,
    fn,
    batch,
    now: deps.now(),
    readEvent: deps.readEvent,
    maxWaiting: deps.maxWaiting,
  });
  const next =
    marked.written && batch.full && batch.cursor !== null ? { ...org, cursor: batch.cursor } : null;
  return { ...marked, next };
}
