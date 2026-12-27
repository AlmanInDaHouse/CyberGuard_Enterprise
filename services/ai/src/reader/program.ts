/**
 * The reader (SPEC-039): one half finds the events and marks them, the other asks. They meet in the
 * tables of the schema `ai`, and neither waits for the other.
 */
import { type Server, createServer } from "node:http";
import type { AddressInfo } from "node:net";
import pino, { type Logger } from "pino";
import { readEvaluation } from "../evaluation/index.js";
import { Asking } from "./asking.js";
import { createClickHouse } from "./clickhouse.js";
import { ConfigError, type ReaderConfig, loadReaderConfig } from "./config.js";
import { answerCopies } from "./copies.js";
import { DailyCheck, type DailyEvent } from "./daily.js";
import { Hostnames } from "./hostnames.js";
import { Line, type Ours } from "./line.js";
import { Loops } from "./loops.js";
import { oneByOne } from "./one-by-one.js";
import { createPool } from "./pool.js";
import { type ReadDeps, readOrg } from "./read-org.js";
import { MissingRightError, checkClickHouse, checkPostgres } from "./rights.js";
import { httpSender } from "./sender-link.js";
import { noticeAmounts } from "./spending.js";
import { type Evaluation, FunctionState } from "./state.js";
import { errorFields } from "./store-events.js";
import { type OrgOn, lookAtSwitches } from "./switches.js";
import { endOverdue } from "./waiting.js";

/** Where the container's own check asks, as it does of ingest and the api. On the loopback: no
 *  other container calls the reader. */
export const HEALTH_PORT = 8082;

/** The switches and the sender are looked at so often (§Operational §1.1; §Data contracts §6). */
const LOOK_MS = 5_000;
const ASK_MS = 1_000;
const COPIES_MS = 1_000;
const SUMMARY_MS = 60_000;
/** A loop that has begun no turn for so long is stuck; the longest wait of any store is 35 s. */
const STUCK_MS = 5 * 60_000;
/** Docker ends a container 10 seconds after it asks it to stop. */
const STOP_MS = 8_000;

export interface ReaderOptions {
  config: ReaderConfig;
  /** For a test alone. The program reads the image's own, and without one that passes it reads no
   *  event and asks nothing (§Operational §13). */
  evaluation?: Evaluation;
  now?: () => Date;
  log?: Logger;
  ours?: Partial<Ours>;
  dailyEvents?: readonly DailyEvent[];
  reading?: Partial<Pick<ReadDeps, "readEvent" | "limit" | "settleMs" | "maxWaiting">>;
  /** The loops' waits, for a test that has no 5 seconds. */
  lookMs?: number;
  askMs?: number;
  againMs?: number;
  healthPort?: number;
}

export interface Reader {
  healthPort: number;
  /** Ends when the program must: `null` after `stop`, or what it lacks. */
  ended: Promise<MissingRightError | null>;
  stop(): Promise<void>;
}

const logger = (config: ReaderConfig): Logger =>
  pino({ level: config.AI_LOG_LEVEL, base: { service: "cg-ai" } });

export async function startReader(options: ReaderOptions): Promise<Reader> {
  const { config, evaluation = readEvaluation(), now = () => new Date() } = options;
  const log = options.log ?? logger(config);
  const lookMs = options.lookMs ?? LOOK_MS;
  const pool = createPool(config.AI_PG_URL, log);
  const ch = createClickHouse(config, log);
  const line = new Line(httpSender(config.AI_SENDER_URL), () => now().getTime(), options.ours);
  const state = new FunctionState({ pool, line, evaluation, now });
  const loops = new Loops(log, options.againMs);
  const daily = new DailyCheck({
    pool,
    line,
    fn: () => state.fn(),
    now,
    events: options.dailyEvents,
  });
  let askNow = () => {};
  const asking = new Asking({
    pool,
    line,
    fn: () => state.fn(),
    now,
    wait: (ms) => loops.pause(Math.min(ms, options.againMs ?? ms)),
    stopped: () => loops.stopping,
    failed: (work, err) => log.warn({ event: "failed", work, ...errorFields(err) }, "failed"),
    free: () => askNow(),
  });
  const reading: ReadDeps = {
    pool,
    ch,
    hostnames: new Hostnames(pool, { now }),
    now,
    ...options.reading,
  };

  let end: (why: MissingRightError | null) => void = () => {};
  const ended = new Promise<MissingRightError | null>((resolve) => {
    end = resolve;
  });
  const counts = { events: 0, marks: 0, texts: 0, no_room: 0, waited_too_long: 0 };
  const notSent: Record<string, number> = {};

  /** A batch of an org. Returns the org when another batch follows at once. */
  const readOne = async (org: OrgOn): Promise<OrgOn | null> => {
    loops.beat("reading");
    const read = await readOrg(reading, org, state.fn());
    state.readOne(now());
    counts.events += read.events;
    counts.marks += read.marks;
    counts.texts += read.texts;
    counts.no_room += read.noRoom;
    for (const [why, n] of Object.entries(read.notRated)) {
      notSent[why] = (notSent[why] ?? 0) + n;
    }
    if (read.texts > 0) askNow();
    return read.next;
  };

  let mayRead = false;
  const readTurn = async (): Promise<undefined> => {
    try {
      let failure: unknown = null;
      let left: OrgOn[] = [];
      let lookAt = 0;
      do {
        // The switches every 5 seconds, also while an org has hours of events to read: another may
        // have gone off, or on.
        if (performance.now() >= lookAt) {
          const fn = state.fn();
          left = (await lookAtSwitches(pool, fn, now())).on;
          line.lookWritten(fn.reported ?? []);
          lookAt = performance.now() + lookMs;
        }
        // After the switches: ClickHouse's silence stops the reading, and not what an admin turned off
        // nor a change of the sender's.
        if (!mayRead) await checkClickHouse(ch);
        mayRead = true;
        // A batch of each org in turn, so that one with a long way to go does not hold the others.
        const next: OrgOn[] = [];
        try {
          await oneByOne(left, async (org) => {
            const more = loops.stopping ? null : await readOne(org);
            if (more !== null) next.push(more);
          });
          if (failure === null) state.read(now());
        } catch (err) {
          failure ??= err;
          state.readingFailed(now());
        }
        left = next;
      } while (left.length > 0 && !loops.stopping);
      if (failure !== null) throw failure;
    } catch (err) {
      if (err instanceof MissingRightError) end(err);
      state.readingFailed(now());
      throw err;
    }
    return undefined;
  };

  // The state first, so that what the other loops read is of this version.
  const stateTurn = async (): Promise<undefined> => {
    let silent: unknown = null;
    try {
      await line.look();
    } catch (err) {
      silent = err;
    }
    await state.write();
    if (silent !== null) throw silent;
    return undefined;
  };

  const startLoops = () => {
    loops.start("state", lookMs, stateTurn);
    loops.start("reading", lookMs, readTurn);
    askNow = loops.start("asking", options.askMs ?? ASK_MS, async () => {
      await asking.fill();
      return undefined;
    }).wake;
    loops.start("queue", lookMs, async () => {
      counts.waited_too_long += await endOverdue(pool, now());
      await noticeAmounts(pool, now());
      return undefined;
    });
    loops.start("daily", lookMs, async () => {
      const result = await daily.turn();
      if (result !== "nothing" && result !== "waits") {
        log.info({ event: "daily_check", result }, "daily check");
      }
      return undefined;
    });
    loops.start("copies", options.askMs ?? COPIES_MS, async () => {
      await answerCopies(pool, now);
      return undefined;
    });
    loops.start("summary", SUMMARY_MS, async () => {
      const { rated, notRated } = asking.counts;
      asking.counts = { rated: 0, notRated: {} };
      const all = { ...counts, rated, not_sent: { ...notSent }, not_rated: notRated };
      for (const key of Object.keys(counts) as (keyof typeof counts)[]) counts[key] = 0;
      for (const key of Object.keys(notSent)) delete notSent[key];
      if (all.events + all.rated + Object.keys(notRated).length > 0) {
        log.info({ event: "triage", ...all }, "triage");
      }
      return undefined;
    });
  };

  // PostgreSQL's rights before anything else. While it does not answer, they are asked again.
  const begin = async () => {
    for (let failing = false; !loops.stopping; ) {
      try {
        await checkPostgres(pool);
        await state.begin();
        startLoops();
        return;
      } catch (err) {
        if (err instanceof MissingRightError) return end(err);
        if (!failing) log.warn({ event: "failed", work: "start", ...errorFields(err) }, "failed");
        failing = true;
        await loops.pause(options.againMs ?? LOOK_MS);
      }
    }
  };
  const begun = begin();

  const health = await listen(options.healthPort ?? HEALTH_PORT, () => loops.alive(STUCK_MS));

  let stopped: Promise<void> | null = null;
  const stop = async () => {
    // What is on its way may still be answered and written; what is not is asked again, 8 at most.
    const all = loops.stop().then(() => Promise.all([begun, asking.settled()]));
    await atMost(STOP_MS, all);
    health.close();
    await atMost(1_000, Promise.allSettled([pool.end(), ch.close()]));
    end(null);
  };
  return {
    healthPort: (health.address() as AddressInfo).port,
    ended,
    stop: () => {
      stopped ??= stop();
      return stopped;
    },
  };
}

/** Waits for `work`, and no longer than `ms`. */
async function atMost(ms: number, work: Promise<unknown>): Promise<void> {
  let timer: NodeJS.Timeout | undefined;
  const late = new Promise((resolve) => {
    timer = setTimeout(resolve, ms);
  });
  await Promise.race([work, late]);
  clearTimeout(timer);
}

function listen(port: number, alive: () => boolean): Promise<Server> {
  const server = createServer((request, response) => {
    const known = request.method === "GET" && request.url === "/health";
    response.statusCode = !known ? 404 : alive() ? 200 : 503;
    response.end();
  });
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", () => resolve(server));
  });
}

/** Why the program ends, in one line. Of an error that is not the reader's own, its name and its code:
 *  the message can quote what it failed on. */
function reasonOf(why: unknown): string {
  if (why instanceof ConfigError || why instanceof MissingRightError) return why.message;
  const { err_name, err_code } = errorFields(why);
  return [err_name ?? "unknown error", err_code].filter((word) => word !== null).join(" ");
}

/** `node dist/reader/index.js`. */
export async function runReader(options: Partial<ReaderOptions> = {}): Promise<void> {
  const fatal = (why: unknown) => process.stderr.write(`cg-ai: fatal: ${reasonOf(why)}\n`);
  let reader: Reader;
  try {
    reader = await startReader({ ...options, config: options.config ?? loadReaderConfig() });
  } catch (err) {
    fatal(err);
    process.exit(1);
  }
  for (const signal of ["SIGINT", "SIGTERM"] as const) {
    process.once(signal, () => void reader.stop());
  }
  const lacks = await reader.ended;
  if (lacks !== null) {
    fatal(lacks);
    await reader.stop();
  }
  process.exit(lacks === null ? 0 : 1);
}
