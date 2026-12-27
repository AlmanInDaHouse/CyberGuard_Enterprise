/**
 * The reader's works, each in a loop of its own that waits for no other (SPEC-039 §Operational §5).
 * One that fails is logged once, tried again in 5 seconds, and logged once more when it works.
 */
import { errorFields } from "./store-events.js";

const AGAIN_MS = 5_000;

export interface LoopLog {
  info(obj: Record<string, unknown>, msg: string): void;
  warn(obj: Record<string, unknown>, msg: string): void;
}

export interface Loop {
  /** Ends the wait it is in, or the next one. */
  wake(): void;
}

export class Loops {
  stopping = false;
  private readonly running: Promise<void>[] = [];
  private readonly beats = new Map<string, number>();
  private readonly waits = new Set<() => void>();

  constructor(
    private readonly log: LoopLog,
    private readonly againMs = AGAIN_MS,
  ) {}

  /** `turn` says how long to wait for the next, or nothing for `everyMs`. */
  start(name: string, everyMs: number, turn: () => Promise<number | undefined>): Loop {
    let woken = false;
    let endWait: (() => void) | null = null;
    const wait = async (ms: number) => {
      if (woken || this.stopping || ms <= 0) return;
      await new Promise<void>((resolve) => {
        const end = () => {
          clearTimeout(timer);
          this.waits.delete(end);
          endWait = null;
          resolve();
        };
        const timer = setTimeout(end, ms);
        endWait = end;
        this.waits.add(end);
      });
    };
    const run = async () => {
      let failing = false;
      while (!this.stopping) {
        this.beat(name);
        woken = false;
        let next = everyMs;
        try {
          next = (await turn()) ?? everyMs;
          if (failing) this.log.info({ event: "works_again", work: name }, "works again");
          failing = false;
        } catch (err) {
          if (!failing) {
            this.log.warn({ event: "failed", work: name, ...errorFields(err) }, "failed");
          }
          failing = true;
          woken = false;
          next = this.againMs;
        }
        await wait(next);
      }
    };
    this.beat(name);
    this.running.push(run());
    return {
      wake: () => {
        woken = true;
        endWait?.();
      },
    };
  }

  /** A long turn says that it goes on. */
  beat(name: string): void {
    this.beats.set(name, performance.now());
  }

  /** Whether each loop has begun a turn in the last `ms`. */
  alive(ms: number): boolean {
    const now = performance.now();
    return [...this.beats.values()].every((at) => now - at < ms);
  }

  /** A wait that a stop ends. */
  async pause(ms: number): Promise<void> {
    if (this.stopping) return;
    await new Promise<void>((resolve) => {
      const end = () => {
        clearTimeout(timer);
        this.waits.delete(end);
        resolve();
      };
      const timer = setTimeout(end, ms);
      this.waits.add(end);
    });
  }

  /** No turn begins after this; it ends when those that run have ended. */
  async stop(): Promise<void> {
    this.stopping = true;
    for (const end of [...this.waits]) end();
    await Promise.all(this.running);
  }
}
