/**
 * The client that carries every request of the tool (SPEC-039 Amendment 2026-12-29, points 1 and 6): the
 * sender is given it as an option, and what is asked without the filter goes by it too. It counts each
 * request before it leaves, sends no text of a recorded hour that nobody has read, asks nothing twice,
 * and ends the run when one of these says so.
 */
import type { EventClass } from "../src/filter/index.js";
import { type Answer, readAnswer } from "../src/message/index.js";
import { estimatedTokens } from "../src/reader/line.js";
import { LIMITS, type Limits, createLimits } from "../src/sender/limits.js";
import type { VendorClient, VendorOutcome } from "../src/sender/vendor.js";
import { ANSWERED, type Ledger } from "./ledger.js";
import { type Answered, type Kind, type RunResults, digestOf } from "./results.js";

/** After so many requests in a row with no answer that rates, the run ends: the reader has waited longer
 *  each time, some 35 minutes in all. */
const NONE_IN_A_ROW = 20;

/** What the requests of now are for. */
export interface Errand {
  kind: Kind;
  results: RunResults;
  /** The texts that were read, for a recorded hour: another ends the run. */
  read?: ReadonlySet<string>;
  /** The second and the third time that a text is asked (point 9). */
  round?: number;
  /** What failed is asked again: that it fails again says nothing new of the vendor. */
  again?: boolean;
}

const nothingSent: VendorOutcome = { word: "unavailable", wait_seconds: null };

/** The parts of a message of ours (SPEC-038 §Data contracts §6). */
function partsOf(message: string): { text: string; class: EventClass; asked: string[] } {
  const { state, questions } = JSON.parse(message) as { state: string; questions: object };
  const named = /^class: (process|network|logon)$/m.exec(state)?.[1];
  return { text: state, class: named as EventClass, asked: Object.keys(questions) };
}

/** An answer that was kept, in the vendor's own form. */
const asGiven = ({ model, answers, input, output, estimated }: Answered): VendorOutcome => ({
  status: 200,
  body: Buffer.from(
    JSON.stringify({
      model,
      answers: Object.fromEntries(
        Object.entries(answers).map(([id, noul]) => [id, { type: "noul", noul }]),
      ),
      ...(estimated ? {} : { usage: { input_tokens: input, output_tokens: output } }),
    }),
  ),
});

export class Carrier implements VendorClient {
  /** Why the run must end, in the tool's words. Nothing leaves once it is set. */
  stopped: string | null = null;
  errand: Errand | null = null;
  /** For what is said while it runs. */
  sent = 0;
  private none = 0;
  /** One for every kind: the sender starts its own count again with each run and knows of no other. */
  private readonly limits: Limits;
  private readonly onTheirWay = new Map<string, Promise<VendorOutcome>>();

  constructor(
    private readonly vendor: VendorClient,
    private readonly ledger: Ledger,
    /** What the vendor takes in a minute, when it is less than the sender's own limit. */
    perMinute: number = LIMITS.perMinute,
  ) {
    this.limits = createLimits({ perMinute });
  }

  async post(message: string, signal: AbortSignal): Promise<VendorOutcome> {
    const { errand } = this;
    if (this.stopped !== null || errand === null) return nothingSent;
    const { text } = partsOf(message);
    if (errand.read !== undefined && !errand.read.has(text)) {
      this.stop("a text of the recorded hour is not in the file that was read: nobody has read it");
      return nothingSent;
    }
    const key = `${digestOf(message)}${errand.round === undefined ? "" : `#${errand.round}`}`;
    const known = errand.results.answer(key);
    if (known !== undefined) return asGiven(known);
    // Two acts with one text are asked once.
    const same = this.onTheirWay.get(key);
    if (same !== undefined) return same;
    const asked = this.ask(errand, key, message, signal);
    this.onTheirWay.set(key, asked);
    try {
      return await asked;
    } finally {
      this.onTheirWay.delete(key);
    }
  }

  private stop(why: string): void {
    this.stopped ??= why;
  }

  private async ask(
    errand: Errand,
    key: string,
    message: string,
    signal: AbortSignal,
  ): Promise<VendorOutcome> {
    const place = this.limits.admit();
    if (!place.admitted) return { word: place.word, wait_seconds: place.wait_seconds };
    try {
      const { part } = errand.results;
      const taken = this.ledger.take(`${part} ${errand.kind}`, Buffer.byteLength(message));
      if (taken === null) {
        this.stop("the next request would pass the ceiling");
        return nothingSent;
      }
      this.sent += 1;
      const from = performance.now();
      const outcome = await this.vendor.post(message, signal);
      if ("word" in outcome) {
        taken.settle(outcome.word, null);
        this.failed(outcome.word, errand);
        return outcome;
      }
      const parts = partsOf(message);
      const answer = readAnswer(outcome.status, outcome.body, parts.asked);
      if (answer === null) {
        taken.settle("bad_answer", null);
        this.failed("bad_answer", errand);
        return outcome;
      }
      const { usage } = answer;
      taken.settle(ANSWERED, usage && { input: usage.input_tokens, output: usage.output_tokens });
      this.none = 0;
      this.keep(errand, { key, message, answer, ms: Math.round(performance.now() - from) });
      return outcome;
    } finally {
      place.done();
    }
  }

  private keep(
    errand: Errand,
    given: { key: string; message: string; answer: Answer; ms: number },
  ): void {
    const { key, message, answer, ms } = given;
    const { text, class: eventClass } = partsOf(message);
    errand.results.keep(errand.kind, {
      key,
      text: digestOf(text),
      class: eventClass,
      model: answer.model,
      answers: answer.answers,
      input: answer.usage?.input_tokens ?? estimatedTokens(message),
      output: answer.usage?.output_tokens ?? 0,
      estimated: answer.usage === null,
      at: new Date().toISOString(),
      ms,
    });
    // Of a recorded hour the digest alone stays here.
    if (errand.kind !== "ordinary") errand.results.keepText(text);
  }

  private failed(word: string, errand: Errand): void {
    if (errand.again !== true || word === "unavailable") this.none += 1;
    if (word === "key") this.stop("the vendor refuses the key, or the account has no credit");
    else if (word === "not_found") this.stop("the address or the model does not exist");
    else if (this.none >= NONE_IN_A_ROW) {
      this.stop(`${NONE_IN_A_ROW} requests in a row had no answer that rates (the last: ${word})`);
    }
  }
}
