import { describe, expect, test } from "vitest";
import { DATA_CODES, MAX_INSERTS, STATE_CODES, insertIsolating } from "../src/routes/isolate.js";

// SPEC-017 Amendment 2026-12-08 (the second), items 1 to 3, on a fake insert: every code of
// the two lists, the halves' order, and the bound. capture_ac_020 to 023 run the same rules
// against the real server and ClickHouse.

/** A ClickHouse error as `@clickhouse/client` raises one: its number as a string. */
function chError(code: string): Error {
  return Object.assign(new Error(`code ${code}`), { code, type: `TYPE_${code}` });
}

/** An insert that refuses any block holding a row of `refused` with `code`, and records each block. */
function fakeInsert(refused: Set<number>, code: string) {
  const calls: number[][] = [];
  const insert = async (rows: number[]) => {
    calls.push([...rows]);
    if (rows.some((r) => refused.has(r))) throw chError(code);
  };
  return { calls, insert };
}

const range = (n: number) => Array.from({ length: n }, (_, i) => i);
const never = () => false;

describe("item 1 — ClickHouse's state", () => {
  test.each([...STATE_CODES])(
    "code %s ends the POST unavailable after one insert",
    async (code) => {
      const { calls, insert } = fakeInsert(new Set([3]), code);
      const end = await insertIsolating([range(10)], insert, never);
      expect(end.kind).toBe("unavailable");
      expect(calls).toHaveLength(1);
    },
  );

  test("a lost connection ends the POST unavailable after one insert", async () => {
    const { calls, insert } = fakeInsert(new Set([3]), "469");
    const end = await insertIsolating([range(10)], insert, () => true);
    expect(end.kind).toBe("unavailable");
    expect(calls).toHaveLength(1);
  });
});

describe("items 2 and 3 — the isolation", () => {
  test.each([...DATA_CODES])("code %s keeps a row apart even alone in its POST", async (code) => {
    const { insert } = fakeInsert(new Set([0]), code);
    const end = await insertIsolating([[0]], insert, never);
    expect(end).toMatchObject({ kind: "settled", keptApart: [{ row: 0 }] });
  });

  test("the halves are the first ⌈n/2⌉ rows, then the rest", async () => {
    const { calls, insert } = fakeInsert(new Set([4]), "469");
    const end = await insertIsolating([range(5)], insert, never);
    expect(calls).toEqual([[0, 1, 2, 3, 4], [0, 1, 2], [3, 4], [3], [4]]);
    expect(end).toMatchObject({ kind: "settled", keptApart: [{ row: 4 }] });
  });

  test("an error outside the lists keeps a row apart beside a stored one", async () => {
    const { insert } = fakeInsert(new Set([5]), "395");
    const end = await insertIsolating([range(8)], insert, never);
    expect(end).toMatchObject({ kind: "settled", keptApart: [{ row: 5 }] });
  });

  test("an error outside the lists fails a row alone in its POST", async () => {
    const { insert } = fakeInsert(new Set([0]), "395");
    expect((await insertIsolating([[0]], insert, never)).kind).toBe("failed");
  });

  test("both halves failing outside the lists end the isolation after three inserts", async () => {
    const { calls, insert } = fakeInsert(new Set([1, 8]), "395");
    expect((await insertIsolating([range(10)], insert, never)).kind).toBe("failed");
    expect(calls).toHaveLength(3);
  });

  test("one refused row of 1024 takes 21 inserts", async () => {
    const { calls, insert } = fakeInsert(new Set([700]), "469");
    const end = await insertIsolating([range(1024)], insert, never);
    expect(end).toMatchObject({ kind: "settled", keptApart: [{ row: 700 }] });
    expect(calls).toHaveLength(21);
  });

  test(`the isolation ends after ${MAX_INSERTS} inserts`, async () => {
    const { calls, insert } = fakeInsert(new Set(range(100)), "469");
    expect((await insertIsolating([range(100)], insert, never)).kind).toBe("failed");
    expect(calls).toHaveLength(MAX_INSERTS);
  });

  test("the bound counts the inserts of every block of the POST", async () => {
    const { calls, insert } = fakeInsert(new Set([10, 110]), "469");
    const end = await insertIsolating([range(100), range(100).map((i) => i + 100)], insert, never);
    expect(end).toMatchObject({ kind: "settled", keptApart: [{ row: 10 }, { row: 110 }] });
    expect(calls.length).toBeLessThanOrEqual(MAX_INSERTS);
  });
});
