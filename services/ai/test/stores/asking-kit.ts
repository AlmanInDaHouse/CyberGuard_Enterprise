import { createHash, randomUUID } from "node:crypto";
import type { EventClass, MapEntry } from "../../src/filter/index.js";
import type { RateReply, RateRequest, SenderConfig } from "../../src/link/index.js";
import type { Question, QuestionSet } from "../../src/message/index.js";
import { Asking } from "../../src/reader/asking.js";
import { DailyCheck, type DailyEvent } from "../../src/reader/daily.js";
import { Line } from "../../src/reader/line.js";
import { SenderSilentError } from "../../src/reader/sender-link.js";
import { type Evaluation, FunctionState } from "../../src/reader/state.js";
import type { Stores } from "./helpers/backends.js";
import { Kit, RECIPIENT, SECOND } from "./reader-kit.js";

// What the tests of the asking share: a sender that answers what the test says, a set of two
// questions, and the reader's second half put together on a database of its own, as `cg_ai`.

const question = (id: string): Question => ({
  id,
  weight: 1,
  instructions: `ask ${id}`,
  criteria: { true: "yes", false: "no" },
});
export const TEST_SET: QuestionSet = {
  id: "triage-test",
  thresholds: { medium: 0.3, high: 0.7 },
  classes: {
    process: [question("one"), question("two")],
    network: [question("one"), question("two")],
    logon: [question("one"), question("two")],
  },
  digest: "0".repeat(64),
};
export const DIGEST = "d".repeat(64);
export const CONFIG: SenderConfig = {
  function: "triage",
  ...RECIPIENT,
  list_digest: DIGEST,
  question_set: TEST_SET.id,
};

export const PASSING: Evaluation = { passed: true, record: { of: "the tests" } };

/** An answer whose greatest product is `p`. */
export const answer = (
  p: number,
  more: Partial<{
    model: string;
    usage: { input_tokens: number; output_tokens: number } | null;
  }> = {},
): RateReply => ({
  model: more.model ?? RECIPIENT.model,
  answers: { one: p, two: 0 },
  usage: more.usage === undefined ? { input_tokens: 700, output_tokens: 9 } : more.usage,
});
export const word = (
  name: Extract<RateReply, { word: string }>["word"],
  waitSeconds: number | null = null,
): RateReply => ({ word: name, wait_seconds: waitSeconds });

/** The sender of a test: `reply` says what each text gets, and `asked` holds what came. */
export class ScriptedSender {
  config_: SenderConfig | null = CONFIG;
  reply: (request: RateRequest) => RateReply | Promise<RateReply> | null = () => answer(0.1);
  readonly asked: RateRequest[] = [];
  most = 0;
  private now = 0;

  async config(): Promise<SenderConfig> {
    if (this.config_ === null) throw new SenderSilentError("ECONNREFUSED", false);
    return this.config_;
  }

  async rate(request: RateRequest): Promise<RateReply> {
    this.asked.push(request);
    this.now += 1;
    this.most = Math.max(this.most, this.now);
    try {
      const reply = await this.reply(request);
      if (reply === null) throw new SenderSilentError("ECONNRESET", true);
      return reply;
    } finally {
      this.now -= 1;
    }
  }

  get texts(): string[] {
    return this.asked.map((r) => r.text);
  }
}

export interface AskRow {
  text_id: string;
  text: string;
  state: string;
  reason: string | null;
  rating: string | null;
  probability: number | null;
  leading_question: string | null;
  address: string | null;
  model: string | null;
  data_version: number | null;
  answered_by: string | null;
  sent_at: Date | null;
  in_use: boolean;
  input_tokens: number | null;
  tokens_estimated: boolean | null;
  arrived_at: Date;
  kept_until: Date;
}

/** The second half of the reader, begun anew by `restart`. */
export class AskKit {
  readonly sender = new ScriptedSender();
  line!: Line;
  state!: FunctionState;
  asking!: Asking;
  stopped = false;

  private constructor(readonly kit: Kit) {}

  static async start(stores: Stores): Promise<AskKit> {
    const kit = new AskKit(await Kit.start(stores));
    await kit.restart();
    return kit;
  }

  get pool() {
    return this.kit.deps.pool;
  }

  readonly now = (): Date => new Date(this.kit.clock);

  /** A new process of the reader: nothing of the last one's memory. */
  async restart(
    evaluation: Evaluation = PASSING,
    { dataVersion = RECIPIENT.data_version as number } = {},
  ): Promise<void> {
    this.line = new Line(this.sender, () => this.kit.clock, {
      listDigest: DIGEST,
      dataVersion,
      loadSet: (id) => {
        if (id !== TEST_SET.id) throw new Error("no such set");
        return TEST_SET;
      },
    });
    this.state = new FunctionState({ pool: this.pool, line: this.line, evaluation, now: this.now });
    this.asking = new Asking({
      pool: this.pool,
      line: this.line,
      fn: () => this.state.fn(),
      now: this.now,
      wait: () => new Promise((resolve) => setTimeout(resolve, 20)),
      stopped: () => this.stopped,
      failed: () => {},
    });
    await this.state.begin();
    await this.look();
  }

  daily(events?: readonly DailyEvent[]): DailyCheck {
    return new DailyCheck({
      pool: this.pool,
      line: this.line,
      fn: () => this.state.fn(),
      now: this.now,
      events,
    });
  }

  /** The 5 seconds' look, as the program's: the sender, the state's row and the switches, and the line
   *  that is told what the look has seen. */
  async look(): Promise<void> {
    await this.line.look().catch(() => {});
    await this.state.write();
    const fn = this.state.fn();
    await this.kit.look(fn);
    this.line.lookWritten(fn.reported ?? []);
  }

  /** Asks until nothing more may go, or nothing waits. */
  async askAll(): Promise<void> {
    do {
      await this.asking.settled();
    } while ((await this.asking.fill()) > 0);
    await this.asking.settled();
  }

  /** The same, moving the clock on until a text may go. Returns the milliseconds it moved. */
  async untilAsked(): Promise<number> {
    const [from, asked] = [this.kit.clock, this.sender.asked.length];
    while (this.sender.asked.length === asked) {
      await this.asking.fill();
      await this.asking.settled();
      if (this.sender.asked.length > asked) break;
      this.kit.clock += SECOND;
      if (this.kit.clock - from > 2 * 3600 * SECOND) throw new Error("nothing asked for 2 hours");
    }
    return this.kit.clock - from;
  }

  /** A text that waits, as the first half writes it, with its map and its event's mark. */
  async wait(
    org: string,
    text: string,
    options: {
      arrived?: number;
      eventClass?: EventClass;
      agent?: string;
      event?: string;
      map?: MapEntry[];
    } = {},
  ): Promise<string> {
    const [agent, event] = [options.agent ?? randomUUID(), options.event ?? randomUUID()];
    const uid = { process: 1007, network: 4001, logon: 3002 }[options.eventClass ?? "process"];
    const at = new Date(options.arrived ?? this.kit.clock - SECOND);
    const { rows } = await this.pool.query<{ text_id: string }>(
      `INSERT INTO ai.texts (org_id, act, class_uid, agent_id, event_id, event_time, arrived_at, text)
       VALUES ($1, $2, $3, $4, $5, $6, $6, $7) RETURNING text_id::text`,
      [org, createHash("sha256").update(randomUUID()).digest(), uid, agent, event, at, text],
    );
    const id = rows[0]?.text_id ?? "";
    await this.pool.query("INSERT INTO ai.maps (text_id, org_id, entries) VALUES ($1, $2, $3)", [
      id,
      org,
      JSON.stringify(options.map ?? []),
    ]);
    await this.pool.query(
      `INSERT INTO ai.event_marks (org_id, agent_id, event_id, class_uid, arrived_at, text_id)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [org, agent, event, uid, at, id],
    );
    return id;
  }

  /** The org's texts by their words. */
  async texts(org: string): Promise<Record<string, AskRow>> {
    const { rows } = await this.kit.super.query<AskRow>(
      "SELECT * FROM ai.texts WHERE org_id = $1 ORDER BY text_id",
      [org],
    );
    return Object.fromEntries(rows.map((r) => [r.text, r]));
  }

  async functionRow(): Promise<Record<string, unknown>> {
    return (await this.kit.super.query("SELECT * FROM ai.functions")).rows[0] ?? {};
  }

  async usage(org: string): Promise<Record<string, unknown>[]> {
    const { rows } = await this.kit.super.query(
      `SELECT to_char(day, 'YYYY-MM-DD') AS day, texts, input_tokens::integer AS input,
              output_tokens::integer AS output, estimated
       FROM ai.usage WHERE org_id = $1 ORDER BY day`,
      [org],
    );
    return rows;
  }

  async notices(kind: string): Promise<{ org_id: string | null; numbers: unknown }[]> {
    const { rows } = await this.kit.super.query(
      "SELECT org_id, numbers FROM ai.notices WHERE kind = $1 ORDER BY notice_id",
      [kind],
    );
    return rows;
  }

  async stop(): Promise<void> {
    this.stopped = true;
    await this.asking.settled();
    await this.kit.stop();
  }
}
