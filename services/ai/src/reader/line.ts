/**
 * The one way from the reader to the sender: what the sender says of itself, whether anything may be
 * asked now, and each text's trip (SPEC-039 §Operational §2 and §5). The queue and the daily check
 * share its 8 places.
 */
import type { EventClass } from "../filter/index.js";
import type { RateRequest, RateWord, SenderConfig } from "../link/index.js";
import { DATA_VERSION, type QuestionSet, buildMessage, loadQuestionSet } from "../message/index.js";
import { LIST_DIGEST } from "../words/index.js";
import { type Outcome, Pace, type VendorState } from "./pace.js";
import { type Rated, rate } from "./rating.js";
import { type SenderLink, SenderSilentError } from "./sender-link.js";
import type { Recipient, Reported } from "./switches.js";

/** What the sender must have in common with the reader. */
export interface Ours {
  listDigest: string;
  dataVersion: number;
  loadSet(id: string): QuestionSet;
}

const OURS: Ours = {
  listDigest: LIST_DIGEST,
  dataVersion: DATA_VERSION,
  loadSet: loadQuestionSet,
};

export interface Tokens {
  input: number;
  output: number;
  /** The vendor sent no count. */
  estimated: boolean;
}

export type Reply =
  | {
      kind: "answer";
      rated: Rated;
      answers: Record<string, number>;
      answeredBy: string;
      tokens: Tokens;
      questionSet: string;
    }
  /** `tokens` with `bad_answer` alone: the vendor worked for it. */
  | { kind: "word"; word: RateWord; tokens: Tokens | null }
  /** `left`: the sender may have taken it before it went silent. */
  | { kind: "no_sender"; left: boolean }
  | { kind: "not_sent" };

/** One token for each 4 characters of what was sent, the questions included (§Operational §7). */
export const estimatedTokens = (message: string): number => Math.ceil(message.length / 4);

/** What the state said before this start, to go on from it. */
export interface Before extends Pick<Recipient, "address" | "model"> {
  state: VendorState;
  since: number;
  lastAnswerAt: number | null;
}

/** A place among the 8, taken before the text is chosen. */
export interface Seat {
  send(eventClass: EventClass, text: string, to: Recipient): Promise<Reply>;
  /** Gives the place back with nothing sent. */
  leave(): void;
}

export class Line {
  pace: Pace;
  /** `GET /config`'s last answer since the start. */
  known: SenderConfig | null = null;
  /** Whether it answered the last time it was asked. */
  answers = false;
  /** Set when the sender's list, data version or question set is not the reader's. */
  differs = false;
  private questions: QuestionSet | null = null;
  private before: Before | null = null;
  /** By recipient. In memory alone: a reader that ends before the next look forgets it. */
  private readonly said = new Map<string, Reported>();
  private readonly ours: Ours;

  constructor(
    private readonly link: SenderLink,
    private readonly now: () => number,
    ours: Partial<Ours> = {},
  ) {
    this.ours = { ...OURS, ...ours };
    this.pace = new Pace(now);
  }

  goOnFrom(before: Before): void {
    this.before = before;
  }

  /** Asks the sender who it is. Throws when it does not answer. */
  async look(): Promise<void> {
    let config: SenderConfig;
    try {
      config = await this.link.config();
    } catch (err) {
      this.answers = false;
      throw err;
    }
    const last = this.known;
    if (last === null || last.address !== config.address || last.model !== config.model) {
      // Another recipient has failed at nothing yet.
      this.pace = new Pace(this.now);
      const { before } = this;
      if (last === null && before?.address === config.address && before.model === config.model) {
        this.pace.startAs(before.state, before.since, before.lastAnswerAt);
      }
    }
    this.known = config;
    this.answers = true;
    const { address, model, data_version } = config;
    this.said.set(JSON.stringify([address, model, data_version]), {
      to: { address, model, data_version },
      at: new Date(this.now()),
    });
    this.questions = null;
    try {
      this.questions = this.ours.loadSet(config.question_set);
    } catch {
      // The image has no such set: the two are of different versions.
    }
    this.differs =
      config.list_digest !== this.ours.listDigest ||
      config.data_version !== this.ours.dataVersion ||
      this.questions === null;
  }

  /** Each recipient that the sender has said that it is since the last look at the switches that was
   *  written, with the last time. A change ends an admin's confirmation, also when nobody could write
   *  it down before it was undone (ADR-0024 §3). */
  reported(): Reported[] {
    return [...this.said.values()];
  }

  /** A look at the switches was written with `seen`. What was said since then stays. */
  lookWritten(seen: readonly Reported[]): void {
    for (const [key, reported] of this.said) if (seen.includes(reported)) this.said.delete(key);
  }

  /** `null` when nothing may be asked now. */
  seat(): Seat | null {
    const { pace, questions } = this;
    if (!this.answers || this.differs || questions === null || pace.room() === 0) return null;
    const trip = pace.begin();
    let open = true;
    const end = (outcome: Outcome) => {
      if (open) pace.end(trip, outcome);
      open = false;
    };
    return {
      leave: () => end({ kind: "not_sent" }),
      send: async (eventClass, text, to) => {
        // The vendor began to fail while the text was chosen.
        if (!pace.stands(trip) || pace !== this.pace) {
          end({ kind: "not_sent" });
          return { kind: "not_sent" };
        }
        const reply = await this.ask(questions, eventClass, text, to);
        end(
          reply.kind === "word"
            ? { kind: "word", word: reply.word, waitSeconds: reply.waitSeconds }
            : { kind: reply.kind },
        );
        return reply;
      },
    };
  }

  private async ask(
    set: QuestionSet,
    eventClass: EventClass,
    text: string,
    to: Recipient,
  ): Promise<Reply & { waitSeconds: number | null }> {
    const request: RateRequest = {
      set: set.id,
      class: eventClass,
      address: to.address,
      model: to.model,
      data_version: to.data_version,
      text,
    };
    let said: Awaited<ReturnType<SenderLink["rate"]>>;
    try {
      said = await this.link.rate(request);
    } catch (err) {
      this.answers = false;
      const left = !(err instanceof SenderSilentError) || err.left;
      return { kind: "no_sender", left, waitSeconds: null };
    }
    const estimate = (): Tokens => ({
      input: estimatedTokens(buildMessage({ set, class: eventClass, model: to.model, text })),
      output: 0,
      estimated: true,
    });
    if ("word" in said) {
      return {
        kind: "word",
        word: said.word,
        tokens: said.word === "bad_answer" ? estimate() : null,
        waitSeconds: said.wait_seconds,
      };
    }
    const tokens =
      said.usage === null
        ? estimate()
        : {
            input: said.usage.input_tokens,
            output: said.usage.output_tokens,
            estimated: false,
          };
    const rated = rate(set, eventClass, said.answers);
    if (rated === null) return { kind: "word", word: "bad_answer", tokens, waitSeconds: null };
    return {
      kind: "answer",
      rated,
      answers: said.answers,
      answeredBy: said.model,
      tokens,
      questionSet: set.id,
      waitSeconds: null,
    };
  }
}
