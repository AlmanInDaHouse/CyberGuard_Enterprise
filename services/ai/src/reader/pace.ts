/**
 * How many texts may go to the sender now, and what the last ones say of the vendor (SPEC-039
 * §Operational §5). It holds no text and asks nothing: the clock is its caller's.
 */
import type { RateWord } from "../link/index.js";

/** §Operational §2. */
export const MAX_IN_FLIGHT = 8;
const FIRST_WAIT_MS = 5_000;
const LONGEST_WAIT_MS = 5 * 60_000;
const HOUR_MS = 60 * 60_000;
/** After so many answers that rate nothing, with no rated text between them, it is the address or the
 *  model: a web page that answers 200 is not paid for each text. */
const UNRATED_IN_A_ROW = 20;
/** The sender says how long its own limit lasts; when it does not, or when it is busy. */
const RATE_WAIT_MS = 5_000;
const BUSY_WAIT_MS = 1_000;

export type VendorState = "working" | "vendor_silent" | "key_refused" | "not_found";

/** What came of one text. `no_sender`: the sender itself did not answer. `not_sent`: its place was
 *  given back. */
export type Outcome =
  | { kind: "answer" }
  | { kind: "word"; word: RateWord; waitSeconds: number | null }
  | { kind: "no_sender" }
  | { kind: "not_sent" };

/** A text on its way. Its turn tells whether it was sent before the vendor began to fail. */
export interface Trip {
  readonly turn: number;
}

export class Pace {
  state: VendorState = "working";
  /** Since when, in milliseconds. */
  since: number;
  /** The last answer that says the vendor works. */
  lastAnswerAt: number | null = null;

  private inFlight = 0;
  private turn = 0;
  private nextAt = 0;
  private wait = FIRST_WAIT_MS;
  private unratedInARow = 0;

  constructor(private readonly now: () => number) {
    this.since = now();
  }

  /** While the vendor fails, one text at a time and only when its wait is over. */
  room(): number {
    if (this.now() < this.nextAt) return 0;
    if (this.state !== "working") return this.inFlight === 0 ? 1 : 0;
    return Math.max(0, MAX_IN_FLIGHT - this.inFlight);
  }

  begin(): Trip {
    this.inFlight += 1;
    return { turn: this.turn };
  }

  /** Whether the vendor stands as it did when the text took its place. */
  stands(trip: Trip): boolean {
    return trip.turn === this.turn;
  }

  end(trip: Trip, outcome: Outcome): void {
    this.inFlight -= 1;
    // Sent before the vendor began to fail, or before it worked again: up to 8 fail together, and
    // count once. A late answer does not say that a key refused since then is taken again.
    if (!this.stands(trip)) return;
    if (outcome.kind === "no_sender" || outcome.kind === "not_sent") return;
    if (outcome.kind === "answer") {
      this.lastAnswerAt = this.now();
      this.works();
      return;
    }
    const said = outcome.waitSeconds === null ? null : outcome.waitSeconds * 1000;
    switch (outcome.word) {
      case "unavailable": {
        if (this.state !== "vendor_silent") this.wait = FIRST_WAIT_MS;
        const wait = Math.min(said === null || said === 0 ? this.wait : said, LONGEST_WAIT_MS);
        this.wait = Math.min(this.wait * 2, LONGEST_WAIT_MS);
        this.fails("vendor_silent", wait);
        return;
      }
      case "key":
        this.fails("key_refused", HOUR_MS);
        return;
      case "not_found":
        this.fails("not_found", HOUR_MS);
        return;
      case "vendor_refused":
      case "bad_answer":
        this.unratedInARow += 1;
        if (this.state === "not_found" || this.unratedInARow >= UNRATED_IN_A_ROW) {
          this.fails("not_found", HOUR_MS);
        } else {
          // The vendor answers and takes the key.
          this.works(this.unratedInARow);
        }
        return;
      case "rate":
        this.nextAt = this.now() + (said ?? RATE_WAIT_MS);
        return;
      case "busy":
        this.nextAt = this.now() + (said ?? BUSY_WAIT_MS);
        return;
      // Nothing reached the vendor, so they say nothing of it.
      case "refused":
      case "changed":
        return;
    }
  }

  /**
   * After a start of the reader, the state it had left: one text goes at once to see whether it
   * still holds, and not 8.
   */
  startAs(state: VendorState, since: number, lastAnswerAt: number | null = null): void {
    this.state = state;
    this.since = since;
    this.lastAnswerAt = lastAnswerAt;
    this.nextAt = 0;
  }

  private works(unratedInARow = 0): void {
    this.unratedInARow = unratedInARow;
    if (this.state === "working") return;
    this.turn += 1;
    this.state = "working";
    this.since = this.now();
    this.nextAt = 0;
  }

  private fails(state: VendorState, waitMs: number): void {
    this.turn += 1;
    if (this.state !== state) {
      this.state = state;
      this.since = this.now();
    }
    this.nextAt = this.now() + waitMs;
  }
}
