/**
 * What the reader and the sender say to each other on `ai-link` (SPEC-039 §Data contracts §6). Both
 * are of one image, and each checks what the other sends.
 */
import { z } from "zod";

/** `GET /config`: what the sender says of itself. Never the key. */
export const senderConfigSchema = z.strictObject({
  function: z.literal("triage"),
  address: z.string().min(1).max(2048),
  model: z.string().min(1).max(100),
  data_version: z.number().int().positive(),
  list_digest: z.string().regex(/^[0-9a-f]{64}$/),
  question_set: z.string().min(1).max(100),
});
export type SenderConfig = z.infer<typeof senderConfigSchema>;

/** The largest body `POST /rate` takes. */
export const MAX_RATE_BYTES = 20 * 1024;

/**
 * `POST /rate`: one text. The address, the model and the data version are those that the admin
 * confirmed, and not the sender's: the sender compares them with its own.
 */
export const rateRequestSchema = z.strictObject({
  set: z.string().min(1).max(100),
  class: z.enum(["process", "network", "logon"]),
  address: z.string().min(1).max(2048),
  model: z.string().min(1).max(100),
  data_version: z.number().int().positive(),
  text: z.string().min(1).max(8192),
});
export type RateRequest = z.infer<typeof rateRequestSchema>;

/**
 * Why there is no answer, in one word:
 *
 * - `changed`: the address, the model or the data version is not the sender's own; nothing was sent;
 * - `refused`: the text, its set or its class did not pass, or the request had another form or size;
 *   nothing was sent;
 * - `rate`: the sender's own limit of a minute or an hour; `busy`: 8 are in flight. Nothing was sent;
 * - `key`: the vendor answered 401, 402 or 403;
 * - `not_found`: 404 or a redirect, any status of 3xx;
 * - `vendor_refused`: 400, 413 or 422;
 * - `bad_answer`: an answer that SPEC-038 §Data contracts §7 refuses, a 2xx that is not 200 too;
 * - `unavailable`: no answer in time, no connection, a certificate not trusted, any other status.
 */
export const RATE_WORDS = [
  "changed",
  "refused",
  "rate",
  "busy",
  "key",
  "not_found",
  "vendor_refused",
  "bad_answer",
  "unavailable",
] as const;
export type RateWord = (typeof RATE_WORDS)[number];

const tokens = z.number().int().min(0).max(1_000_000);

/** The answer to `POST /rate`, status 200 in both forms. */
export const rateReplySchema = z.union([
  z.strictObject({
    model: z.string().min(1).max(100),
    answers: z.record(z.string(), z.number().min(0).max(1)),
    usage: z.strictObject({ input_tokens: tokens, output_tokens: tokens }).nullable(),
  }),
  z.strictObject({
    word: z.enum(RATE_WORDS),
    /**
     * The seconds to wait: what the vendor said, up to 300, with any of its refusals; or, with `rate`,
     * those until the minute or the hour has room, up to 3,600. `null` when nobody said any.
     */
    wait_seconds: z.number().int().min(0).nullable(),
  }),
]);
export type RateReply = z.infer<typeof rateReplySchema>;
