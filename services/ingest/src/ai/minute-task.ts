import { sendFailureCode } from "../notify/errors.js";

/** What ingest does for the AI runs this often (SPEC-039 §Data contracts §5, §Operational §9). */
export const AI_INTERVAL_MS = 60_000;

/** The log surface of these tasks; the listeners' `log` satisfies it. */
export interface TaskLog {
  info(obj: Record<string, unknown>, msg: string): void;
  error(obj: Record<string, unknown>, msg: string): void;
}

export interface MinuteTaskDeps {
  /** One round; `stopped` turns true when the service is stopping. */
  run: (stopped: () => boolean) => Promise<void>;
  log: TaskLog;
  /** The line of a round that fails, and the one of the first that works after it. */
  failed: string;
  worksAgain: string;
  /** AI_INTERVAL_MS unless a test shortens it. */
  intervalMs?: number;
}

export interface MinuteTask {
  /** Cancels the next round and awaits the one in flight. */
  stop(): Promise<void>;
}

/**
 * Runs a task now and then every minute from the start of the last, never two at once: a round
 * longer than a minute is followed at once by the next. Each task has a timer of its own, so that
 * none waits for another nor for detection. A round that fails harms nothing else: it is one line
 * with the error's code, however many follow it, and another line when a round works again.
 */
export function startMinuteTask(deps: MinuteTaskDeps): MinuteTask {
  const intervalMs = deps.intervalMs ?? AI_INTERVAL_MS;
  let stopped = false;
  let failing = false;
  let timer: NodeJS.Timeout | undefined;
  let inFlight: Promise<void> = Promise.resolve();

  async function round(): Promise<void> {
    const began = performance.now();
    try {
      await deps.run(() => stopped);
      if (failing) deps.log.info({}, deps.worksAgain);
      failing = false;
    } catch (err) {
      if (!failing) deps.log.error({ code: sendFailureCode(err) }, deps.failed);
      failing = true;
    }
    if (stopped) return;
    timer = setTimeout(begin, Math.max(0, intervalMs - (performance.now() - began)));
  }
  function begin(): void {
    inFlight = round();
  }
  begin();

  return {
    async stop(): Promise<void> {
      stopped = true;
      clearTimeout(timer);
      await inFlight;
    },
  };
}
