/** Why an event gives no text (SPEC-038 §Data contracts §2). */
export const NOT_SENT_REASONS = [
  "cut",
  "unavailable",
  "too_long",
  "not_closed",
  "filter_failed",
] as const;
export type NotSentReason = (typeof NOT_SENT_REASONS)[number];

/** Raised inside the filter when an event cannot leave; its caller turns it into the reason. */
export class NotSent extends Error {
  constructor(readonly reason: NotSentReason) {
    super(reason);
    this.name = "NotSent";
  }
}

// What is read of a text and what is written of it. A longer one is refused, not cut: what a cut
// leaves out is what somebody put there to be left out.
export const MAX_READ = 4096;
export const MAX_WRITTEN = { line: 4096, path: 2048 } as const;
/** Any other field, read and written. */
export const MAX_OTHER = 256;
export const MAX_TEXT = 8192;
export const MAX_DECODED = 2;
