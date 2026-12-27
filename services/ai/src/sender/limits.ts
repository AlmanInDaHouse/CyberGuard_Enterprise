/**
 * The sender's own limit (SPEC-039 §Operational §2): so many texts in any minute and in any hour,
 * and so many in flight, for the installation. It is what bounds a compromised reader (R27). The
 * count is in memory, and a restart starts it at zero (*Risks*).
 */
export interface LimitFigures {
  perMinute: number;
  perHour: number;
  inFlight: number;
}

export const LIMITS: LimitFigures = { perMinute: 300, perHour: 12_000, inFlight: 8 };

export type Admission =
  /** The text is counted. `done` gives its place back, once, when its answer is in. */
  | { admitted: true; done: () => void }
  /** `wait_seconds` says when the minute or the hour has room again. */
  | { admitted: false; word: "rate" | "busy"; wait_seconds: number | null };

export interface Limits {
  admit(): Admission;
}

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;

/** `now`, in milliseconds, is a clock that a step of the system's time does not move. */
export function createLimits(options: Partial<LimitFigures> & { now?: () => number } = {}): Limits {
  const { perMinute, perHour, inFlight, now = () => performance.now() } = { ...LIMITS, ...options };
  // When each text of the last hour left, oldest first: at most `perHour` numbers.
  const left: number[] = [];
  let flying = 0;

  /** The seconds until one of the last `most` texts is `span` old, or 0 with room already. */
  const wait = (at: number, most: number, span: number): number => {
    const oldest = left[left.length - most];
    return oldest === undefined ? 0 : Math.max(0, Math.ceil((oldest + span - at) / 1000));
  };

  return {
    admit() {
      const at = now();
      while (left[0] !== undefined && left[0] + HOUR <= at) left.shift();
      const seconds = Math.max(wait(at, perMinute, MINUTE), wait(at, perHour, HOUR));
      if (seconds > 0) return { admitted: false, word: "rate", wait_seconds: seconds };
      if (flying >= inFlight) return { admitted: false, word: "busy", wait_seconds: null };
      left.push(at);
      flying += 1;
      let given = false;
      return {
        admitted: true,
        done: () => {
          if (!given) flying -= 1;
          given = true;
        },
      };
    },
  };
}
