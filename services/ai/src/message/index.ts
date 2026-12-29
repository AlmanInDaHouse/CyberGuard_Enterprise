/**
 * The message to a decision model and its answer (SPEC-038 §Data contracts §6 to §8).
 */
import type { EventClass } from "../filter/index.js";
import type { QuestionSet } from "./questions.js";

export { type Answer, MAX_ANSWER_BYTES, readAnswer } from "./answer.js";
export { type Question, type QuestionSet, loadQuestionSet } from "./questions.js";

/** The question set of this version (SPEC-039 §Operational §4). */
export const QUESTION_SET = "triage-1";

/** What kind of data leaves (§Data contracts §8). 2: a SID says which of Windows' own groups it is. */
export const DATA_VERSION = 2;

/** The fixed user agent: no version and no name of the client (§Data contracts §6). */
export const USER_AGENT = "CyberGuard";

/** The body of the POST: §6's JSON and nothing else. The weights and the thresholds stay here. */
export function buildMessage(input: {
  set: QuestionSet;
  class: EventClass;
  model: string;
  text: string;
}): string {
  return JSON.stringify({
    model: input.model,
    state: input.text,
    questions: Object.fromEntries(
      input.set.classes[input.class].map((q) => [
        q.id,
        {
          type: "noul",
          instructions: q.instructions,
          criteria: { true: q.criteria.true, false: q.criteria.false },
        },
      ]),
    ),
  });
}

/**
 * The headers of the POST: these and no other. `node:https` sends them as they are and adds only
 * `connection`; `fetch` would add its own `accept`, `accept-language`, `sec-fetch-mode` and
 * `accept-encoding`.
 */
export function messageHeaders(address: URL, key: string, body: string): Record<string, string> {
  return {
    host: address.host,
    "content-type": "application/json",
    "content-length": String(Buffer.byteLength(body)),
    authorization: `Bearer ${key}`,
    "user-agent": USER_AGENT,
  };
}
