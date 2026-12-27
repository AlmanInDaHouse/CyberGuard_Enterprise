import type { PoolClient } from "pg";
import type { z } from "zod";
import { appendAudit } from "../auth/audit.js";
import type { RequestContext } from "../auth/service.js";
import { ConflictError, NotFoundError, StoreUnavailableError } from "../errors.js";
import { iso, sessionOf } from "../fleet/paging.js";
import { inSnapshot } from "../overview/queries.js";
import type { Services } from "../services.js";
import { asStore, inTransaction } from "../stores.js";
import {
  type CopyBody,
  FORM_VERSION,
  type Pair,
  type PriceBody,
  type SwitchBody,
} from "./params.js";
import {
  COUNT_DAYS,
  type FunctionRow,
  type Mark,
  PRICE_COLUMNS,
  type Price,
  type PriceRow,
  type Spent,
  hasAgent,
  priceOf,
  readCopy,
  readFunction,
  readMarks,
  readModelChange,
  readNotRated,
  readPrice,
  readRemoval,
  readSpending,
  readSwitch,
  readWaiting,
} from "./queries.js";

/**
 * SPEC-039 §Operational §6, §7 and §10 — the AI's switch, its price, its marks, its state and the
 * copies of what was sent. The schema `ai` is another service's, and only these routes touch it: when
 * it is missing or fails, they answer 503 `ai_unavailable` and nothing else of the api changes.
 *
 * Each act of a person is a row of the schema `ai` and its `audit_log` row in one transaction. The
 * read of a copy commits its audit row before the copy is sent.
 */

/** `GET /v1/ai`. */
export interface AiStatus {
  function: "triage";
  passed: boolean;
  evaluation: { date: unknown; model: unknown; figures: unknown } | null;
  on: boolean;
  confirm_again: boolean;
  /** The last switch. `by`, the email of the admin who turned it, is for an admin alone. */
  switched: { on: boolean; at: string; by: string | null } | null;
  state: string;
  state_since: string | null;
  last_answer_at: string | null;
  read_at: string | null;
  model_is_the_evaluated: boolean | null;
  model_changed_since: string | null;
  waiting: number;
  /** The days that `not_rated` counts. */
  days: number;
  not_rated: Record<string, number>;
  removal: { removed_at: string; deleted_on: string } | null;
  admin: {
    address: string | null;
    model: string | null;
    data_version: number | null;
    form_version: number;
    price: Price | null;
    spending: { today: Spent; month: Spent };
    amount_passed: boolean | null;
  } | null;
}

/** `GET /v1/ai/copies/:id`. */
export type CopyAnswer =
  | { state: "waiting" }
  | { state: "refused"; reason: string }
  | {
      state: "ready";
      text: string;
      named_text: string;
      event: { agent_id: string; event_id: string; computer: string | null; time: string };
      same_event: boolean;
      /** Where the text went, the model that was asked and when. */
      address: string;
      model: string;
      sent_at: string;
      kept_until: string;
    };

/** A failure of the database under these routes is the AI's, whatever failed. */
async function fromAi<T>(work: () => Promise<T>): Promise<T> {
  try {
    return await work();
  } catch (err) {
    if (err instanceof StoreUnavailableError) {
      throw new StoreUnavailableError(err.cause, "ai_unavailable");
    }
    throw err;
  }
}

/** The state that the page says. A reader whose last round is old has stopped, and says nothing of
 *  it itself: the store has been silent since that round. One that is not there has no sender. */
function stateOf(fn: FunctionRow | undefined): { state: string; since: string | null } {
  if (!fn || fn.gone) return { state: "no_sender", since: null };
  if (fn.stopped) return { state: "stores_silent", since: iso(fn.read_at) };
  return { state: fn.state, since: fn.state_since.toISOString() };
}

function evaluationOf(fn: FunctionRow | undefined): AiStatus["evaluation"] {
  if (!fn?.evaluation) return null;
  const { date = null, model = null, figures = null } = fn.evaluation;
  return { date, model, figures };
}

export function createAiService({ pg: rawPool, auth }: Pick<Services, "pg" | "auth">) {
  const pool = asStore(rawPool);

  const audited = (
    db: PoolClient,
    ctx: RequestContext,
    action: string,
    targetId: string | null,
    detail: Record<string, string>,
  ) => {
    const session = sessionOf(ctx);
    return appendAudit(db, {
      userId: session.user_id,
      orgId: session.org_id,
      action,
      targetId,
      outcome: "ok",
      sourceIp: ctx.sourceIp,
      correlationId: ctx.correlationId,
      detail,
    });
  };

  /** Turning on: what the form showed must be what the sender reports now, so that nobody accepts
   *  what they did not read. */
  async function turnOn(
    db: PoolClient,
    body: Extract<z.infer<typeof SwitchBody>, { on: true }>,
    ctx: RequestContext,
  ): Promise<Date> {
    const session = sessionOf(ctx);
    const fn = await readFunction(db);
    if (fn && !fn.passed) throw new ConflictError("the evaluation has not passed", "not_passed");
    // With no round of the reader's in two minutes, what the sender said last is nobody's word now.
    const reads = fn !== undefined && fn.read_at !== null && !fn.stopped;
    if (!reads || fn.state === "no_sender" || fn.address === null) {
      throw new ConflictError("no sender reports a recipient", "no_sender");
    }
    if (
      body.address !== fn.address ||
      body.model !== fn.model ||
      body.data_version !== fn.data_version ||
      body.form_version !== FORM_VERSION
    ) {
      throw new ConflictError("the form is not the current one", "changed");
    }
    const r = await db.query<{ created_at: Date }>(
      `INSERT INTO ai.switches
         (org_id, function, turned_on, address, model, data_version, form_version, time_zone,
          user_id)
       VALUES ($1, 'triage', true, $2, $3, $4, $5, $6, $7) RETURNING created_at`,
      [
        session.org_id,
        body.address,
        body.model,
        body.data_version,
        body.form_version,
        body.time_zone,
        session.user_id,
      ],
    );
    await audited(db, ctx, "ai.switch.on", null, {
      function: "triage",
      address: body.address,
      model: body.model,
      data_version: String(body.data_version),
      form_version: String(body.form_version),
      time_zone: body.time_zone,
    });
    return r.rows[0]?.created_at as Date;
  }

  /** Turning off takes nothing of the sender's, and is taken in a version that has not passed. Its
   *  audit row names the model and the form of the switch it ends, when there was one. */
  async function turnOff(db: PoolClient, ctx: RequestContext): Promise<Date> {
    const session = sessionOf(ctx);
    const last = await db.query<{ model: string; form_version: number }>(
      `SELECT model, form_version FROM ai.switches
        WHERE org_id = $1 AND function = 'triage' AND turned_on
        ORDER BY switch_id DESC LIMIT 1`,
      [session.org_id],
    );
    const r = await db.query<{ created_at: Date }>(
      `INSERT INTO ai.switches (org_id, function, turned_on, user_id)
       VALUES ($1, 'triage', false, $2) RETURNING created_at`,
      [session.org_id, session.user_id],
    );
    const ended = last.rows[0];
    await audited(db, ctx, "ai.switch.off", null, {
      function: "triage",
      ...(ended ? { model: ended.model, form_version: String(ended.form_version) } : {}),
    });
    return r.rows[0]?.created_at as Date;
  }

  return {
    /** `GET /v1/ai/marks`. */
    marks(pairs: Pair[], ctx: RequestContext): Promise<{ marks: Mark[] }> {
      return fromAi(() =>
        inSnapshot(rawPool, async (db) => ({
          marks: await readMarks(db, sessionOf(ctx).org_id, pairs),
        })),
      );
    },

    /** `GET /v1/ai`: the address, the model, the price, the spending and who turned it on or off
     *  are an admin's. */
    status(ctx: RequestContext): Promise<AiStatus> {
      const session = sessionOf(ctx);
      const org = session.org_id;
      const isAdmin = session.role === "admin";
      return fromAi(() =>
        inSnapshot(rawPool, async (db) => {
          const fn = await readFunction(db);
          const { switched, ...now } = await readSwitch(db, org);
          const evaluation = evaluationOf(fn);
          const { state, since } = stateOf(fn);
          const spent = isAdmin ? await readSpending(db, org) : null;
          return {
            function: "triage" as const,
            passed: fn?.passed ?? false,
            evaluation,
            ...now,
            switched: switched && { ...switched, by: isAdmin ? switched.by : null },
            state,
            state_since: since,
            last_answer_at: iso(fn?.last_answer_at ?? null),
            read_at: iso(fn?.read_at ?? null),
            model_is_the_evaluated: fn?.model && evaluation ? fn.model === evaluation.model : null,
            model_changed_since:
              fn?.address && fn.model ? await readModelChange(db, fn.address, fn.model) : null,
            waiting: await readWaiting(db, org),
            days: COUNT_DAYS,
            not_rated: await readNotRated(db, org, null),
            removal: await readRemoval(db),
            admin: spent && {
              address: fn?.address ?? null,
              model: fn?.model ?? null,
              data_version: fn?.data_version ?? null,
              form_version: FORM_VERSION,
              price: await readPrice(db, org),
              spending: { today: spent.today, month: spent.month },
              amount_passed: spent.amount_passed,
            },
          };
        }),
      );
    },

    /** `POST /v1/ai/triage/switch`. The code is taken before anything is looked up, as in each act
     *  that asks for one (SPEC-037 §Operational §2); a refused one writes the act's own row. */
    async turn(
      body: z.infer<typeof SwitchBody>,
      ctx: RequestContext,
    ): Promise<{ on: boolean; at: string }> {
      if (body.on) await auth.requireCode(body.totp_code, { action: "ai.switch.on" }, ctx);
      const at = await fromAi(() =>
        inTransaction(pool, (db) => (body.on ? turnOn(db, body, ctx) : turnOff(db, ctx))),
      );
      return { on: body.on, at: at.toISOString() };
    },

    /** `POST /v1/ai/triage/price`. */
    setPrice(body: z.infer<typeof PriceBody>, ctx: RequestContext): Promise<Price> {
      const session = sessionOf(ctx);
      return fromAi(() =>
        inTransaction(pool, async (db) => {
          const r = await db.query<PriceRow>(
            `INSERT INTO ai.prices
               (org_id, function, input_per_million, output_per_million, currency, notice_amount,
                user_id)
             VALUES ($1, 'triage', $2::numeric, $3::numeric, $4, $5::numeric, $6)
             RETURNING ${PRICE_COLUMNS}`,
            [
              session.org_id,
              body.input_per_million,
              body.output_per_million,
              body.currency,
              body.notice_amount,
              session.user_id,
            ],
          );
          const price = priceOf(r.rows[0] as PriceRow);
          await audited(db, ctx, "ai.price.set", null, {
            function: "triage",
            input_per_million: price.input_per_million,
            output_per_million: price.output_per_million,
            currency: price.currency,
            ...(price.notice_amount === null ? {} : { notice_amount: price.notice_amount }),
          });
          return price;
        }),
      );
    },

    /** `POST /v1/ai/copies`: the reader answers it, within its limit of an hour. */
    requestCopy(
      body: z.infer<typeof CopyBody>,
      ctx: RequestContext,
    ): Promise<{ request_id: string }> {
      const session = sessionOf(ctx);
      return fromAi(() =>
        inTransaction(pool, async (db) => {
          if (!(await hasAgent(db, session.org_id, body.agent_id))) throw new NotFoundError();
          const r = await db.query<{ request_id: string }>(
            `INSERT INTO ai.copy_requests (org_id, user_id, agent_id, event_id)
             VALUES ($1, $2, $3, $4) RETURNING request_id`,
            [session.org_id, session.user_id, body.agent_id, body.event_id],
          );
          const requestId = r.rows[0]?.request_id as string;
          await audited(db, ctx, "ai.copy.request", body.event_id, {
            agent_id: body.agent_id,
            request_id: requestId,
          });
          return { request_id: requestId };
        }),
      );
    },

    /** `GET /v1/ai/copies/:id`: the text and the names back, once their audit row is committed. */
    readCopy(requestId: string, ctx: RequestContext): Promise<CopyAnswer> {
      const session = sessionOf(ctx);
      return fromAi(() =>
        inTransaction(pool, async (db): Promise<CopyAnswer> => {
          const row = await readCopy(db, session.org_id, session.user_id, requestId);
          if (!row || !(row.answered ? row.alive : row.fresh)) throw new NotFoundError();
          if (!row.answered) return { state: "waiting" };
          if (row.reason !== null) return { state: "refused", reason: row.reason };
          await audited(db, ctx, "ai.copy.read", row.event_id, {
            agent_id: row.agent_id,
            request_id: requestId,
          });
          // `copies_text_or_reason`: an answer with no reason has these.
          return {
            state: "ready",
            text: row.text as string,
            named_text: row.named_text as string,
            event: {
              agent_id: row.from_agent as string,
              event_id: row.from_event as string,
              computer: row.computer,
              time: (row.event_time as Date).toISOString(),
            },
            same_event: row.from_agent === row.agent_id && row.from_event === row.event_id,
            address: row.address as string,
            model: row.model as string,
            sent_at: (row.sent_at as Date).toISOString(),
            kept_until: (row.kept_until as Date).toISOString(),
          };
        }),
      );
    },

    /** `GET /v1/agents/:id/ai`. */
    agentCounts(
      agentId: string,
      ctx: RequestContext,
    ): Promise<{ days: number; total: number; not_rated: Record<string, number> }> {
      const org = sessionOf(ctx).org_id;
      return fromAi(() =>
        inSnapshot(rawPool, async (db) => {
          if (!(await hasAgent(db, org, agentId))) throw new NotFoundError();
          const not_rated = await readNotRated(db, org, agentId);
          const total = Object.values(not_rated).reduce((sum, n) => sum + n, 0);
          return { days: COUNT_DAYS, total, not_rated };
        }),
      );
    },
  };
}

export type AiService = ReturnType<typeof createAiService>;
