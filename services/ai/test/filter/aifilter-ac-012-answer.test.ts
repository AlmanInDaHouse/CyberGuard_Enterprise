/**
 * aifilter_ac_012 (SPEC-038 §Data contracts §7): the answer's form is accepted, and anything else is
 * refused whole. The bytes are a third party's.
 */
import { describe, expect, it } from "vitest";
import { MAX_ANSWER_BYTES, readAnswer } from "../../src/message/index.js";

const ASKED = ["first", "second"] as const;
const bytes = (text: string): Uint8Array => new TextEncoder().encode(text);
const good = () => ({
  model: "a-model",
  answers: {
    first: { type: "noul", noul: 0.25 },
    second: { type: "noul", noul: 1 },
  } as Record<string, unknown>,
  usage: { input_tokens: 812, output_tokens: 2 } as unknown,
});
const answerTo = (body: unknown, status = 200) =>
  readAnswer(status, bytes(JSON.stringify(body)), ASKED);
const READ = {
  model: "a-model",
  answers: { first: 0.25, second: 1 },
  usage: { input_tokens: 812, output_tokens: 2 },
};
/** The good answer, with the text of `first`'s number replaced as it is on the wire. */
const withNumber = (number: string) =>
  readAnswer(200, bytes(JSON.stringify(good()).replace("0.25", () => number)), ASKED);

describe("aifilter_ac_012 (the answer): accepted", () => {
  it("aifilter_ac_012: the form, with its usage and without", () => {
    expect(answerTo(good())).toEqual(READ);
    const { usage: _, ...without } = good();
    expect(answerTo(without)).toEqual({ ...READ, usage: null });
    // A server that writes what it lacks as null says the same.
    expect(answerTo({ ...without, usage: null })).toEqual({ ...READ, usage: null });
  });

  it("aifilter_ac_012: the ends of each bound", () => {
    const body = good();
    body.model = "m".repeat(100);
    body.answers.first = { type: "noul", noul: 0 };
    body.usage = { input_tokens: 0, output_tokens: 1_000_000 };
    expect(answerTo(body)).toEqual({
      model: "m".repeat(100),
      answers: { first: 0, second: 1 },
      usage: { input_tokens: 0, output_tokens: 1_000_000 },
    });
    const full = bytes(JSON.stringify(good()).padEnd(MAX_ANSWER_BYTES, " "));
    expect(full.length).toBe(64 * 1024);
    expect(readAnswer(200, full, ASKED)).toEqual(READ);
  });

  it("aifilter_ac_012: a member that the form does not name is dropped, at every level", () => {
    const body = {
      id: "extra",
      ...good(),
      choices: [{ text: "extra" }],
      usage: { input_tokens: 812, output_tokens: 2, cached: "extra" },
    };
    body.answers.first = { type: "noul", noul: 0.25, reason: "extra" };
    const answer = answerTo(body);
    expect(answer).toEqual(READ);
    expect(JSON.stringify(answer)).not.toContain("extra");
  });

  it("aifilter_ac_012: a member named __proto__ beside the form is dropped and changes no object", () => {
    const text = JSON.stringify(good()).replace("{", () => '{"__proto__":{"polluted":1},');
    const answer = readAnswer(200, bytes(text), ASKED);
    expect(answer).toEqual(READ);
    expect((answer as unknown as { polluted?: unknown }).polluted).toBeUndefined();
    expect(({} as { polluted?: unknown }).polluted).toBeUndefined();
  });

  it("aifilter_ac_012: of a member that comes twice the last one counts, and is held to the form", () => {
    const twice = (second: string) =>
      readAnswer(
        200,
        bytes(JSON.stringify(good()).replace('"second"', () => `"first":${second},"second"`)),
        ASKED,
      );
    expect(twice('{"type":"noul","noul":0.5}')?.answers).toEqual({ first: 0.5, second: 1 });
    expect(twice('{"type":"noul","noul":2}')).toBeNull();
  });
});

describe("aifilter_ac_012 (the answer): refused", () => {
  const refuses = (name: string, answer: () => unknown) =>
    it(`aifilter_ac_012: ${name}`, () => {
      // Without this, a reader that refuses everything would pass.
      expect(answerTo(good())).toEqual(READ);
      expect(answer()).toBeNull();
    });
  const changed = (name: string, change: (body: ReturnType<typeof good>) => void) =>
    refuses(name, () => {
      const body = good();
      change(body);
      return answerTo(body);
    });

  for (const status of [201, 204, 301, 400, 401, 429, 500, 0, Number.NaN])
    refuses(`status ${status}`, () => answerTo(good(), status));

  changed("a missing question", (b) => {
    b.answers = { first: b.answers.first };
  });
  changed("an extra question", (b) => {
    b.answers.third = { type: "noul", noul: 0 };
  });
  changed("another question in the place of one asked", (b) => {
    b.answers = { first: b.answers.first, third: b.answers.second };
  });
  refuses("an extra question named __proto__", () => {
    const text = JSON.stringify(good()).replace(
      '"second"',
      () => '"__proto__":{"type":"noul","noul":0},"second"',
    );
    return readAnswer(200, bytes(text), ASKED);
  });
  refuses("a question asked that every object seems to have", () =>
    readAnswer(200, bytes('{"model":"m","answers":{}}'), ["toString"]),
  );
  changed("a string for a number", (b) => {
    b.answers.first = { type: "noul", noul: "0.25" };
  });
  changed("a bare number for an answer", (b) => {
    b.answers.first = 0.25;
  });
  changed("an answer of another type", (b) => {
    b.answers.first = { type: "score", noul: 0.25 };
  });
  changed("an answer with no type", (b) => {
    b.answers.first = { noul: 0.25 };
  });
  changed("an answer with no number", (b) => {
    b.answers.first = { type: "noul" };
  });
  for (const number of ["1.01", "-0.01", "1e400", "-1e400", "null", "true", "[0.25]"])
    refuses(`${number} for a number`, () => withNumber(number));
  for (const number of ["NaN", "Infinity", "0x1", "01", ".5"])
    refuses(`${number}, which is no JSON, for a number`, () => withNumber(number));

  for (const [name, model] of [
    ["empty", ""],
    ["of 101 characters", "m".repeat(101)],
    ["with a line feed at its end", "a-model\n"],
    ["with a character outside ASCII", "mod\u00e8le"],
    ["with a control character", "a\u001b[31mmodel"],
    ["that is a number", 7],
  ] as const)
    changed(`a model ${name}`, (b) => {
      (b as { model: unknown }).model = model;
    });
  refuses("no model", () => {
    const { model: _, ...without } = good();
    return answerTo(without);
  });
  refuses("no answers", () => answerTo({ model: "a-model" }));
  changed("a list of answers", (b) => {
    (b as { answers: unknown }).answers = [b.answers.first, b.answers.second];
  });

  for (const [name, usage] of [
    ["a list", []],
    ["without one of its members", { input_tokens: 1 }],
    ["below zero", { input_tokens: -1, output_tokens: 1 }],
    ["over the bound", { input_tokens: 1_000_001, output_tokens: 1 }],
    ["with a fraction", { input_tokens: 1.5, output_tokens: 1 }],
    ["with a string", { input_tokens: "1", output_tokens: 1 }],
  ] as const)
    changed(`a usage ${name}`, (b) => {
      b.usage = usage;
    });

  refuses("a body of one byte over the bound", () =>
    readAnswer(200, bytes(JSON.stringify(good()).padEnd(MAX_ANSWER_BYTES + 1, " ")), ASKED),
  );
  refuses("a body that is not JSON", () => readAnswer(200, bytes("<html></html>"), ASKED));
  refuses("an empty body", () => readAnswer(200, new Uint8Array(0), ASKED));
  refuses("a body cut in the middle", () =>
    readAnswer(200, bytes(JSON.stringify(good()).slice(0, -1)), ASKED),
  );
  refuses("a body that is not UTF-8", () => {
    // In a member that would be dropped, so that the bytes alone are the reason.
    const body = bytes(JSON.stringify({ ...good(), note: "?" }));
    body[body.lastIndexOf(0x3f)] = 0xff;
    return readAnswer(200, body, ASKED);
  });
  for (const text of ["null", "7", '"text"', "[]", "true"])
    refuses(`the JSON value ${text}`, () => readAnswer(200, bytes(text), ASKED));
  refuses("lists nested as deep as the bound lets them", () =>
    readAnswer(200, bytes("[".repeat(MAX_ANSWER_BYTES)), ASKED),
  );
  refuses("objects nested in an answer as deep as the bound lets them", () => {
    const deep = `${'{"a":'.repeat(10_000)}1${"}".repeat(10_000)}`;
    return withNumber(deep);
  });
});
