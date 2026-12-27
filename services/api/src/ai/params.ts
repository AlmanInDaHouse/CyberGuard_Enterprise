import { z } from "zod";
import { totpCode } from "../auth/schemas.js";
import { BadRequestError } from "../errors.js";
import { UUID } from "../fleet/paging.js";

/**
 * SPEC-039 §Operational §6, §7 and §10 — what the AI's routes take, checked before any store is
 * read: a body with another field, or a value that a table of the schema `ai` would refuse, is a
 * 400.
 */

/** The version of the text that the form of §Operational §6 shows. It goes up with each change of
 *  that text, so that an admin who read another is asked to read this one. */
export const FORM_VERSION = 1;

/** The most events a page asks the marks of at once. */
export const MAX_PAIRS = 100;

const uuid = z
  .string()
  .regex(UUID)
  .transform((s) => s.toLowerCase());

const version = z.number().int().min(1).max(2_147_483_647);

/** A time zone by its name in the tz database. A bare offset is refused: it has no summer time. */
const timeZone = z
  .string()
  .max(64)
  .regex(/^[A-Za-z][A-Za-z0-9_+/-]*$/)
  .refine((name) => {
    try {
      new Intl.DateTimeFormat("en", { timeZone: name });
      return true;
    } catch {
      return false;
    }
  });

/** `POST /v1/ai/triage/switch`. On, it says what the form showed and takes a fresh code; off, it
 *  takes nothing, and a code there is a field too many. */
export const SwitchBody = z.discriminatedUnion("on", [
  z
    .object({
      on: z.literal(true),
      address: z.string().min(1).max(2048),
      model: z.string().min(1).max(100),
      data_version: version,
      form_version: version,
      time_zone: timeZone,
      totp_code: totpCode,
    })
    .strict(),
  z.object({ on: z.literal(false) }).strict(),
]);

/** An amount in decimal digits, as its column keeps it: a string, so that no float rounds it. */
const decimal = (whole: number, decimals: number) =>
  z.string().regex(new RegExp(`^[0-9]{1,${whole}}([.][0-9]{1,${decimals}})?$`));

/** `POST /v1/ai/triage/price`. An amount of nothing is no notice, which is written `null`. */
export const PriceBody = z
  .object({
    input_per_million: decimal(6, 6),
    output_per_million: decimal(6, 6),
    currency: z.enum(["EUR", "USD"]),
    notice_amount: decimal(10, 2)
      .refine((s) => /[1-9]/.test(s))
      .nullable(),
  })
  .strict();

/** `POST /v1/ai/copies`. */
export const CopyBody = z.object({ agent_id: uuid, event_id: uuid }).strict();

/** An event as a mark is keyed: by its agent too (§Data contracts §2). */
export interface Pair {
  agentId: string;
  eventId: string;
}

/** `pairs`: 1 to 100 of `<agent_id>.<event_id>`, separated by commas, each once. */
export function parsePairs(raw: unknown): Pair[] {
  if (typeof raw !== "string") throw new BadRequestError("malformed pairs");
  const parts = raw.split(",", MAX_PAIRS + 1);
  if (parts.length > MAX_PAIRS) throw new BadRequestError("too many pairs");
  const seen = new Set<string>();
  return parts.map((part) => {
    const pair = part.toLowerCase();
    const [agentId, eventId, ...rest] = pair.split(".");
    if (!agentId || !eventId || rest.length > 0 || !UUID.test(agentId) || !UUID.test(eventId)) {
      throw new BadRequestError("malformed pairs");
    }
    if (seen.has(pair)) throw new BadRequestError("repeated pair");
    seen.add(pair);
    return { agentId, eventId };
  });
}
