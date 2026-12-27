/**
 * The vendor's answer (SPEC-038 §Data contracts §7). Its bytes are a third party's: what the form
 * names is checked and copied, and nothing else of them goes on.
 */

export interface Answer {
  model: string;
  /** By the id of each question asked, a number from 0 to 1. */
  answers: Record<string, number>;
  usage: { input_tokens: number; output_tokens: number } | null;
}

/** The largest body that is read. */
export const MAX_ANSWER_BYTES = 64 * 1024;

const MAX_TOKENS = 1_000_000;
const MODEL = /^[\x20-\x7e]{1,100}$/;

type Members = Record<string, unknown>;
const isObject = (value: unknown): value is Members =>
  value !== null && typeof value === "object" && !Array.isArray(value);
/** A member of the object itself, and never one that every object has. */
const member = (object: Members, name: string): unknown =>
  Object.hasOwn(object, name) ? object[name] : undefined;
const isTokens = (value: unknown): value is number =>
  Number.isInteger(value) && (value as number) >= 0 && (value as number) <= MAX_TOKENS;

/** The bytes' JSON, or `undefined`: they are not UTF-8, not JSON, or nested past what can be read. */
function parse(body: Uint8Array): unknown {
  try {
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(body));
  } catch {
    return undefined;
  }
}

/**
 * §7's form, or `null` for anything else. `asked` holds the ids of the questions sent.
 *
 * Written by hand and not with zod: `z.record` leaves out a key named `__proto__`, and that extra
 * question must refuse the answer as any other. Of a member that comes twice the last one counts, as
 * JSON.parse has it, and the form holds for that one.
 */
export function readAnswer(
  status: number,
  body: Uint8Array,
  asked: readonly string[],
): Answer | null {
  if (status !== 200 || body.length > MAX_ANSWER_BYTES) return null;
  const parsed = parse(body);
  if (!isObject(parsed)) return null;

  const model = member(parsed, "model");
  if (typeof model !== "string" || !MODEL.test(model)) return null;

  const given = member(parsed, "answers");
  if (!isObject(given) || Object.keys(given).length !== asked.length) return null;
  const answers: [string, number][] = [];
  for (const id of asked) {
    const answer = member(given, id);
    if (!isObject(answer) || member(answer, "type") !== "noul") return null;
    const noul = member(answer, "noul");
    // 1e400 is read as Infinity, which the upper bound refuses.
    if (typeof noul !== "number" || !(noul >= 0 && noul <= 1)) return null;
    answers.push([id, noul]);
  }

  let usage: Answer["usage"] = null;
  // Absent or null: the server does not count.
  if ((member(parsed, "usage") ?? null) !== null) {
    if (!isObject(parsed.usage)) return null;
    const input_tokens = member(parsed.usage, "input_tokens");
    const output_tokens = member(parsed.usage, "output_tokens");
    if (!isTokens(input_tokens) || !isTokens(output_tokens)) return null;
    usage = { input_tokens, output_tokens };
  }
  return { model, answers: Object.fromEntries(answers), usage };
}
