import Fastify, { type FastifyInstance } from "fastify";
import { z } from "zod";
import { whyNotClosed } from "../closed/index.js";
import {
  MAX_RATE_BYTES,
  type RateReply,
  type RateWord,
  type SenderConfig,
  rateRequestSchema,
} from "../link/index.js";
import {
  type Answer,
  DATA_VERSION,
  QUESTION_SET,
  type QuestionSet,
  buildMessage,
  loadQuestionSet,
  readAnswer,
} from "../message/index.js";
import { LIST_DIGEST } from "../words/index.js";
import type { SenderSettings } from "./config.js";
import { type LimitFigures, createLimits } from "./limits.js";
import { type SentLog, createSentLog } from "./log.js";
import { type VendorClient, type VendorOptions, createVendorClient } from "./vendor.js";

/**
 * How long the texts in flight have to end once the sender is told to stop. Docker kills a container
 * 10 s after its stop, and a text can take 20: what has not ended by then is given up, and the
 * reader sends it again (F3).
 */
export const STOP_MS = 7_000;
/** And how long the reader's own connections have after it. */
const LAST_MS = 1_000;

/** What the sender takes from SPEC-038's code. A test can put its own in the place of any. */
export interface SenderParts {
  whyNotClosed: (text: unknown) => string | null;
  questionSet: QuestionSet;
  dataVersion: number;
  listDigest: string;
  buildMessage: typeof buildMessage;
  readAnswer: (status: number, body: Uint8Array, asked: readonly string[]) => Answer | null;
}

export interface SenderOptions {
  settings: SenderSettings;
  parts?: Partial<SenderParts>;
  limits?: Partial<LimitFigures> & { now?: () => number };
  vendor?: Pick<VendorOptions, "publicRoots" | "connectMs" | "totalMs">;
  /** What carries the requests, in the place of the sender's own. The evaluation's tool gives one that
   *  counts them (SPEC-039 Amendment 2026-12-29); the image's program gives none, and no variable,
   *  argument or route names one. */
  client?: VendorClient;
  log?: SentLog;
  stopMs?: number;
}

export interface Sender {
  app: FastifyInstance;
  /** Refuses what comes, ends what is in flight and closes. */
  stop(): Promise<void>;
}

/**
 * The form of a request, with the set and the class of any name: an unknown one is told after the
 * recipient, in the order of §Operational §3.
 */
const requestForm = rateRequestSchema.extend({ class: z.string().max(100) });

const word = (word: RateWord, wait_seconds: number | null = null): RateReply => ({
  word,
  wait_seconds,
});

/**
 * The sender (SPEC-039 §Data contracts §6): two routes for the reader and one for the container's
 * check. It trusts nobody (F6). Whatever `POST /rate` does not take is `refused`, a body of another
 * form too, and no answer says more than its word.
 */
export function buildSender(options: SenderOptions): Sender {
  const { settings, stopMs = STOP_MS } = options;
  const parts: SenderParts = {
    whyNotClosed,
    questionSet: options.parts?.questionSet ?? loadQuestionSet(QUESTION_SET),
    dataVersion: DATA_VERSION,
    listDigest: LIST_DIGEST,
    buildMessage,
    readAnswer,
    ...options.parts,
  };
  const { questionSet } = parts;
  const limits = createLimits(options.limits);
  const vendor = options.client ?? createVendorClient({ ...settings, ...options.vendor });
  const log = options.log ?? createSentLog();
  const stopping = new AbortController();
  let closing = false;

  const config: SenderConfig = {
    function: "triage",
    address: settings.address,
    model: settings.model,
    data_version: parts.dataVersion,
    list_digest: parts.listDigest,
    question_set: questionSet.id,
  };

  /** The checks in the order of §Operational §3, then the one request. */
  const rate = async (body: unknown): Promise<RateReply> => {
    const form = requestForm.safeParse(body);
    if (!form.success) return word("refused");
    const asked = form.data;
    if (
      asked.address !== config.address ||
      asked.model !== config.model ||
      asked.data_version !== config.data_version
    ) {
      return word("changed");
    }
    const known = rateRequestSchema.shape.class.safeParse(asked.class);
    if (asked.set !== questionSet.id || !known.success) return word("refused");
    // The questions are those of the class that the text itself names in its first line.
    if (!asked.text.startsWith(`class: ${known.data}\n`)) return word("refused");
    if (parts.whyNotClosed(asked.text) !== null) return word("refused");
    const message = parts.buildMessage({
      set: questionSet,
      class: known.data,
      model: config.model,
      text: asked.text,
    });
    const ids = questionSet.classes[known.data].map((question) => question.id);

    const place = limits.admit();
    if (!place.admitted) return word(place.word, place.wait_seconds);
    try {
      const outcome = await vendor.post(message, stopping.signal);
      const reply =
        "word" in outcome
          ? word(outcome.word, outcome.wait_seconds)
          : (answerOf(outcome.body, ids) ?? word("bad_answer"));
      log.sent({
        size: asked.text.length,
        outcome: "word" in reply ? reply.word : "answered",
      });
      return reply;
    } finally {
      place.done();
    }
  };

  const answerOf = (body: Buffer, ids: readonly string[]): Answer | null => {
    try {
      return parts.readAnswer(200, body, ids);
    } catch {
      return null;
    }
  };

  // Fastify's own lines name the request, so there are none.
  const app = Fastify({ logger: false, bodyLimit: MAX_RATE_BYTES });
  app.addHook("preClose", async () => {
    closing = true;
  });
  // A connection that the reader keeps would hold the stop until it ends by itself.
  app.addHook("onSend", async (_req, reply) => {
    if (closing) reply.header("connection", "close");
  });
  // An error's message can quote what it was given: none leaves, and none is logged.
  app.setErrorHandler(async (_err, req, reply) => {
    if (req.routeOptions.url === "/rate") return reply.code(200).send(word("refused"));
    return reply.code(500).send();
  });
  app.setNotFoundHandler(async (_req, reply) => reply.code(404).send());

  app.get("/health", async (_req, reply) => reply.code(200).send());
  app.get("/config", async () => config);
  app.post("/rate", async (req) => rate(req.body));

  return {
    app,
    async stop() {
      const late = setTimeout(() => stopping.abort(), stopMs);
      const last = setTimeout(() => app.server.closeAllConnections(), stopMs + LAST_MS);
      try {
        await app.close();
      } finally {
        clearTimeout(late);
        clearTimeout(last);
      }
    },
  };
}
