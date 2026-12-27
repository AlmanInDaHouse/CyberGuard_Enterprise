import type pg from "pg";
import { beforeEach, describe, expect, test, vi } from "vitest";
import { startAiExpiry } from "../src/ai/expiry.js";

// triage_ac_015 and triage_ac_023, the part of ingest's call that needs no database: when it calls
// the function that deletes, what a failure writes, and how it stops. The clock is the test's.

interface Line {
  level: "info" | "error";
  msg: string;
  fields: Record<string, unknown>;
}

function logTo(lines: Line[]) {
  const line = (level: Line["level"]) => (fields: Record<string, unknown>, msg: string) => {
    lines.push({ level, msg, fields });
  };
  return { info: line("info"), error: line("error") };
}

/** A pool whose one query is `answer`'s, and the time and the text of each. */
function fakePool(answer: (call: number) => Promise<Record<string, string>>) {
  const calls: { at: number; text: string }[] = [];
  const query = async (text: string) => {
    calls.push({ at: Date.now(), text });
    return { rows: [await answer(calls.length)] };
  };
  return { calls, pool: { query } as unknown as pg.Pool };
}

const MINUTE = 60_000;
const nothing = { texts_gone: "0", copies_gone: "0" };
const pause = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));
const refusal = (code: string) => Object.assign(new Error("a word of a row at 10.0.0.7"), { code });

beforeEach(() => {
  vi.useFakeTimers({ now: 0 });
  return () => {
    vi.useRealTimers();
  };
});

describe("ingest's call of ai.delete_expired()", () => {
  test("triage_ac_015 (ingest's call): at its start and every minute, with no argument", async () => {
    const { calls, pool } = fakePool(async () => {
      await pause(5000);
      return nothing;
    });
    const task = startAiExpiry(pool, logTo([]));
    await vi.advanceTimersByTimeAsync(3 * MINUTE);
    // From the start of the last call, not from its end: a copy goes within a minute of its hour.
    expect(calls.map((c) => c.at)).toEqual([0, MINUTE, 2 * MINUTE, 3 * MINUTE]);
    expect(new Set(calls.map((c) => c.text))).toEqual(
      new Set(["SELECT * FROM ai.delete_expired()"]),
    );
    const stopping = task.stop();
    await vi.advanceTimersByTimeAsync(5000);
    await stopping;
  });

  test("triage_ac_015 (ingest's call): it calls until nothing goes, since each call is bounded", async () => {
    const { calls, pool } = fakePool(async (n) =>
      n <= 3 ? { texts_gone: "0", copies_gone: "1000" } : nothing,
    );
    const task = startAiExpiry(pool, logTo([]));
    await vi.advanceTimersByTimeAsync(MINUTE - 1);
    expect(calls.map((c) => c.at)).toEqual([0, 0, 0, 0]);
    await task.stop();
  });

  test("triage_ac_015 (ingest's call): one longer than a minute is followed at once, and never overlaps", async () => {
    let inside = 0;
    let most = 0;
    const { calls, pool } = fakePool(async () => {
      inside += 1;
      most = Math.max(most, inside);
      await pause(90_000);
      inside -= 1;
      return nothing;
    });
    const task = startAiExpiry(pool, logTo([]));
    await vi.advanceTimersByTimeAsync(3 * MINUTE + 10);
    // The fake clock gives a timer of 0 ms one millisecond, as Node does.
    expect(calls.map((c) => c.at)).toEqual([0, 90_001, 180_002]);
    expect(most).toBe(1);
    const stopping = task.stop();
    await vi.advanceTimersByTimeAsync(90_000);
    await stopping;
  });

  test("triage_ac_023 (a failure): one line with the code and not one a minute, and another when it works again", async () => {
    const lines: Line[] = [];
    // The function missing, then a refused right, then an hour of nothing wrong, then missing again.
    const { calls, pool } = fakePool(async (n) => {
      if (n <= 5) throw refusal("42883");
      if (n <= 10) throw refusal("42501");
      if (n === 71) throw refusal("3F000");
      return nothing;
    });
    const task = startAiExpiry(pool, logTo(lines));
    await vi.advanceTimersByTimeAsync(9 * MINUTE);
    expect(calls).toHaveLength(10);
    expect(lines).toEqual([{ level: "error", msg: "ai_expiry_failed", fields: { code: "42883" } }]);
    await vi.advanceTimersByTimeAsync(60 * MINUTE);
    expect(lines.slice(1)).toEqual([{ level: "info", msg: "ai_expiry_works_again", fields: {} }]);
    await vi.advanceTimersByTimeAsync(5 * MINUTE);
    expect(lines.slice(2)).toEqual([
      { level: "error", msg: "ai_expiry_failed", fields: { code: "3F000" } },
      { level: "info", msg: "ai_expiry_works_again", fields: {} },
    ]);
    expect(JSON.stringify(lines)).not.toContain("10.0.0.7");
    await task.stop();
  });

  test("triage_ac_015 (ingest's call): a stop waits for the call in flight, and none follows it", async () => {
    const { calls, pool } = fakePool(async () => {
      await pause(4000);
      return { texts_gone: "1000" };
    });
    const task = startAiExpiry(pool, logTo([]));
    await vi.advanceTimersByTimeAsync(1000);
    let stopped = false;
    const stopping = task.stop().then(() => {
      stopped = true;
    });
    await vi.advanceTimersByTimeAsync(2000);
    expect(stopped).toBe(false);
    await vi.advanceTimersByTimeAsync(1000);
    await stopping;
    await vi.advanceTimersByTimeAsync(10 * MINUTE);
    expect(calls).toHaveLength(1);
  });
});
