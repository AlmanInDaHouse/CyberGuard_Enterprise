import type pg from "pg";

/** How long a name is kept. A computer's name changes seldom, and a new agent is asked for at once. */
const KEPT_MS = 60_000;

/**
 * The computers' names, `ingest.agents.hostname`, by the agent: the filter needs the name to hide it
 * wherever the event holds it (SPEC-038 §Data contracts §3). Read for a whole batch at a time.
 */
export class Hostnames {
  readonly #pool: pg.Pool;
  readonly #keptMs: number;
  readonly #now: () => Date;
  readonly #names = new Map<string, { name: string | null; until: number }>();

  constructor(pool: pg.Pool, options: { keptMs?: number; now?: () => Date } = {}) {
    this.#pool = pool;
    this.#keptMs = options.keptMs ?? KEPT_MS;
    this.#now = options.now ?? (() => new Date());
  }

  /** The name of each agent, or `null` for one that `agents` does not have. */
  async of(agentIds: Iterable<string>): Promise<Map<string, string | null>> {
    const now = this.#now().getTime();
    for (const [id, kept] of this.#names) if (kept.until <= now) this.#names.delete(id);
    const wanted = new Set(agentIds);
    const missing = [...wanted].filter((id) => !this.#names.has(id));
    if (missing.length > 0) {
      const { rows } = await this.#pool.query<{ agent_id: string; hostname: string | null }>(
        "SELECT agent_id::text, hostname FROM ingest.agents WHERE agent_id = ANY($1::uuid[])",
        [missing],
      );
      const found = new Map(rows.map((r) => [r.agent_id, r.hostname]));
      for (const id of missing) {
        this.#names.set(id, { name: found.get(id) ?? null, until: now + this.#keptMs });
      }
    }
    return new Map([...wanted].map((id) => [id, this.#names.get(id)?.name ?? null]));
  }
}
