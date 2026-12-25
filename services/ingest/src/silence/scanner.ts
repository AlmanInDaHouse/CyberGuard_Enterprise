import type { Config } from "../config.js";
import type { Services } from "../services.js";
import { type SilenceLog, type SilenceScan, createSilenceScan } from "./scan.js";

/** The time from the end of a scan to the start of the next (SPEC-036 §Operational §2). */
export const SILENCE_SCAN_INTERVAL_MS = 60_000;

export interface SilenceScannerDeps {
  /** Detection's interval, whose off-switch is the scanner's too: 0 or less runs no scan. */
  intervalMs: number;
  scan: SilenceScan;
}

export interface SilenceScanner {
  /**
   * Cancel the next scan and await the one in flight, which ends with the agent it is at: its
   * transaction and, if it committed, its notice and its playbooks, each within its own limit.
   */
  stop(): Promise<void>;
}

/**
 * Start the scanner, beside the detection driver: a scan now, and each later one 60 s after the last
 * ended, so that no two overlap.
 */
export function startSilenceScanner(deps: SilenceScannerDeps): SilenceScanner {
  if (deps.intervalMs <= 0) return { stop: () => Promise.resolve() };

  let stopped = false;
  let timer: NodeJS.Timeout | undefined;
  let inFlight: Promise<void> = Promise.resolve();

  function run(): void {
    // A scan logs its own failures; whatever escaped it, the next one runs.
    inFlight = deps
      .scan(() => stopped)
      .catch(() => {})
      .finally(() => {
        if (!stopped) timer = setTimeout(run, SILENCE_SCAN_INTERVAL_MS);
      });
  }
  run();

  return {
    async stop(): Promise<void> {
      stopped = true;
      clearTimeout(timer);
      await inFlight;
    },
  };
}

/** The scanner on the service's stores, its health guard and its senders. */
export function startProdSilenceScanner(
  config: Config,
  services: Services,
  log: SilenceLog,
): SilenceScanner {
  return startSilenceScanner({
    intervalMs: config.INGEST_DETECT_INTERVAL_MS,
    scan: createSilenceScan({
      pool: services.pool,
      health: services.health,
      log,
      ...(services.notify === null ? {} : { notify: services.notify }),
      ...(services.soar === null ? {} : { soar: services.soar }),
    }),
  });
}
