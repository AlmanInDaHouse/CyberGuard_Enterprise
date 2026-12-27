import { describe, expect, it } from "vitest";
import { type Outcome, Pace } from "../../src/reader/pace.js";

const SECOND = 1000;
const MINUTE = 60 * SECOND;
const HOUR = 60 * MINUTE;
const word = (name: string, waitSeconds: number | null = null): Outcome => ({
  kind: "word",
  word: name as never,
  waitSeconds,
});

function paced() {
  const clock = { now: 1_000_000 };
  const pace = new Pace(() => clock.now);
  /** One text sent and what came of it. */
  const one = (outcome: Outcome) => pace.end(pace.begin(), outcome);
  /** How long until one can be sent, looking each second. */
  const untilRoom = () => {
    const from = clock.now;
    while (pace.room() === 0) {
      clock.now += SECOND;
      if (clock.now - from > 2 * HOUR) throw new Error("no text can be sent for 2 hours");
    }
    return clock.now - from;
  };
  return { clock, pace, one, untilRoom };
}

describe("triage_ac_011 (failures): the waits", () => {
  it("triage_ac_011 (at most 8 in flight)", () => {
    const { pace } = paced();
    expect(pace.room()).toBe(8);
    const trips = Array.from({ length: 8 }, () => pace.begin());
    expect(pace.room()).toBe(0);
    pace.end(trips[0] as never, { kind: "answer" });
    expect(pace.room()).toBe(1);
  });

  it("triage_ac_011 (no answer): 5 seconds, twice as long each time, up to 5 minutes, then all again", () => {
    const { pace, one, untilRoom, clock } = paced();
    const began = clock.now;
    const waits: number[] = [];
    for (let i = 0; i < 9; i += 1) {
      one(word("unavailable"));
      expect(pace.state).toBe("vendor_silent");
      waits.push(untilRoom() / SECOND);
      expect(pace.room()).toBe(1);
    }
    expect(waits).toEqual([5, 10, 20, 40, 80, 160, 300, 300, 300]);
    expect(pace.since).toBe(began);
    one({ kind: "answer" });
    expect(pace.state).toBe("working");
    expect(pace.room()).toBe(8);
    one(word("unavailable"));
    expect(untilRoom()).toBe(5 * SECOND);
  });

  it("triage_ac_011 (no answer): what the vendor says to wait, up to 5 minutes", () => {
    const { one, untilRoom } = paced();
    one(word("unavailable", 42));
    expect(untilRoom()).toBe(42 * SECOND);
    one(word("unavailable", 7200));
    expect(untilRoom()).toBe(5 * MINUTE);
  });

  it("triage_ac_011 (no answer): 8 that fail together are one failure", () => {
    const { pace, untilRoom } = paced();
    const trips = Array.from({ length: 8 }, () => pace.begin());
    for (const trip of trips) pace.end(trip, word("unavailable"));
    expect(untilRoom()).toBe(5 * SECOND);
  });

  it.each([
    ["key", "key_refused"],
    ["not_found", "not_found"],
  ])("triage_ac_011 (%s): one text each hour until one is answered", (name, state) => {
    const { pace, one, untilRoom, clock } = paced();
    const began = clock.now;
    for (let i = 0; i < 3; i += 1) {
      one(word(name));
      expect(pace.state).toBe(state);
      expect(untilRoom()).toBe(HOUR);
      expect(pace.room()).toBe(1);
      const trip = pace.begin();
      expect(pace.room()).toBe(0);
      pace.end(trip, word(name));
      expect(untilRoom()).toBe(HOUR);
    }
    expect(pace.since).toBe(began);
    one({ kind: "answer" });
    expect(pace.state).toBe("working");
    expect(pace.room()).toBe(8);
  });

  it("triage_ac_011 (a refused key): an answer to a text sent before the refusal does not end it", () => {
    const { pace } = paced();
    const [early, late] = [pace.begin(), pace.begin()];
    pace.end(early, word("key"));
    pace.end(late, { kind: "answer" });
    expect(pace.state).toBe("key_refused");
    expect(pace.room()).toBe(0);
    expect(pace.lastAnswerAt).toBeNull();
  });

  it.each([
    ["refused texts", ["vendor_refused"]],
    ["bad answers", ["bad_answer"]],
    ["the two in any mixture", ["bad_answer", "vendor_refused", "vendor_refused"]],
  ])(
    "triage_ac_011 (20 answers in a row that rate nothing, %s): they do as a wrong address, and 19 do not",
    (_, words) => {
      const { pace, one, untilRoom } = paced();
      let n = 0;
      const unrated = (times: number) => {
        for (let i = 0; i < times; i += 1) one(word(words[n++ % words.length] as string));
      };
      unrated(19);
      expect(pace.state).toBe("working");
      expect(pace.room()).toBe(8);
      // A rated text begins the count again.
      one({ kind: "answer" });
      unrated(19);
      expect(pace.state).toBe("working");
      unrated(1);
      expect(pace.state).toBe("not_found");
      expect(untilRoom()).toBe(HOUR);
      unrated(1);
      expect(pace.state).toBe("not_found");
      expect(untilRoom()).toBe(HOUR);
      one({ kind: "answer" });
      expect(pace.state).toBe("working");
      expect(pace.room()).toBe(8);
    },
  );

  it("triage_ac_011 (20 in a row): what never reached the vendor, or got no answer, is none of them", () => {
    const { pace, one, clock } = paced();
    for (let i = 0; i < 19; i += 1) one(word("bad_answer"));
    for (const name of ["refused", "changed", "busy", "rate", "unavailable"]) {
      one(word(name));
      clock.now += 5 * MINUTE;
    }
    one({ kind: "no_sender" });
    expect(pace.state).toBe("vendor_silent");
    one(word("bad_answer"));
    expect(pace.state).toBe("not_found");
  });

  it("triage_ac_011 (the sender's own limit): it waits what the sender says and is no fault of the vendor's", () => {
    const { pace, one, untilRoom } = paced();
    one(word("rate", 17));
    expect(pace.state).toBe("working");
    expect(untilRoom()).toBe(17 * SECOND);
    expect(pace.room()).toBe(8);
    one(word("busy"));
    expect(pace.state).toBe("working");
    expect(untilRoom()).toBe(SECOND);
  });

  it("triage_ac_011 (the sender's own limit): it does not end the hour's try of a refused key", () => {
    const { pace, one, untilRoom } = paced();
    one(word("key"));
    untilRoom();
    one(word("rate", 10));
    expect(pace.state).toBe("key_refused");
    expect(untilRoom()).toBe(10 * SECOND);
    expect(pace.room()).toBe(1);
  });

  it("triage_ac_011 (the sender refuses a text, or its answer is bad): the next goes at once", () => {
    const { pace, one } = paced();
    one(word("refused"));
    one(word("bad_answer"));
    one(word("changed"));
    expect(pace.state).toBe("working");
    expect(pace.room()).toBe(8);
  });

  it("triage_ac_011 (the reader starts again with the key refused): it tries one text, not 8", () => {
    const { pace, one, untilRoom } = paced();
    pace.startAs("key_refused", 1234);
    expect(pace.since).toBe(1234);
    expect(pace.room()).toBe(1);
    one(word("key"));
    expect(pace.since).toBe(1234);
    expect(untilRoom()).toBe(HOUR);
  });
});
