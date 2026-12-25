/**
 * SPEC-036 §Operational §2 — the health guard: `healthy_since`, the start of the current stretch in
 * which the heartbeat route could record a heartbeat. A store that fails keeps every agent's
 * `last_seen` from moving, so at its recovery every agent would look silent; nothing is raised of an
 * agent that said nothing until the stretch is as old as the silence that raises it.
 *
 * It lives in the process alone: the store that failed may be the one that would hold it. Its clock
 * is the monotonic one, so that a step of ingest's wall clock does not move it.
 */
export class HealthGuard {
  private since: number;

  constructor(private readonly clock: () => number = () => performance.now()) {
    this.since = clock();
  }

  /** A new stretch starts now: a store failed the route, or a scan failed or came late. */
  reset(): void {
    this.since = this.clock();
  }

  /** How long the current stretch has lasted, in milliseconds. */
  healthyMs(): number {
    return this.clock() - this.since;
  }
}
