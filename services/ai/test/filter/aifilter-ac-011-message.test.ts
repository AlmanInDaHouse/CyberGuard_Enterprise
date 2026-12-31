/**
 * aifilter_ac_011 (SPEC-038 §Data contracts §6 and §8): the message is exactly §6's form for each
 * question set and class, and the data version changes with the language it names.
 */
import { createHash } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { LANGUAGE, whyNotClosed } from "../../src/closed/index.js";
import { MAX_DECODED, MAX_OTHER, MAX_READ } from "../../src/filter/not-sent.js";
import {
  DATA_VERSION,
  QUESTION_SET,
  buildMessage,
  loadQuestionSet,
  messageHeaders,
} from "../../src/message/index.js";
import { parseQuestionSet } from "../../src/message/questions.js";
import { ACCEPTED, keyOf, put, without } from "./accepted.js";

const FOLDER = new URL("../../questions/", import.meta.url);
const FILES = readdirSync(FOLDER);
const CLASSES = ["process", "network", "logon"] as const;
/** SPEC-039 §Operational §4: what the first set asks of each class. */
const FIRST_SET = {
  process: [
    "runs_hidden_code",
    "takes_secrets",
    "weakens_defences",
    "stays_after_restart",
    "reaches_others",
    "poses_as_another",
    "speaks_to_the_reader",
  ],
  network: ["reaches_others", "poses_as_another", "calls_out_oddly", "speaks_to_the_reader"],
  logon: ["odd_logon", "speaks_to_the_reader"],
};
/** The same section's, with its Amendment 2026-12-31: what the second set asks. */
const SECOND_SET = {
  ...FIRST_SET,
  process: [
    "runs_hidden_code",
    "odd_parent",
    "takes_secrets",
    "weakens_defences",
    "stays_after_restart",
    "reaches_others",
    "opens_a_way_out",
    "gives_rights",
    "poses_as_another",
    "speaks_to_the_reader",
  ],
};
const MODEL = "a-model";
const TEXT = 'class: process\nactivity: launch\nimage: "a\\b"';

interface FileQuestion {
  id: string;
  instructions: string;
  criteria: { true: string; false: string };
  weight: number;
}
interface QuestionFile {
  id: string;
  thresholds: { medium: number; high: number };
  classes: Record<(typeof CLASSES)[number], FileQuestion[]>;
}
const bytesOf = (file: string): Buffer => readFileSync(new URL(file, FOLDER));
const read = (file: string): QuestionFile => JSON.parse(bytesOf(file).toString("utf8"));

describe("aifilter_ac_011 (the message)", () => {
  it("aifilter_ac_011: the folder holds the two sets, and question sets alone", () => {
    expect(FILES).toEqual(["triage-1.json", "triage-2.json"]);
    for (const file of FILES) expect(file).toMatch(/^[a-z][a-z0-9-]*\.json$/);
  });

  for (const file of FILES) {
    const id = file.replace(/\.json$/, "");
    for (const cls of CLASSES) {
      it(`aifilter_ac_011: ${id}, ${cls}: the request is exactly the form`, () => {
        const questions = read(file).classes[cls];
        const body = buildMessage({
          set: loadQuestionSet(id),
          class: cls,
          model: MODEL,
          text: TEXT,
        });
        // Written out here member by member, so a new one or another order fails.
        const asked = questions.map(
          (q) =>
            `${JSON.stringify(q.id)}:{"type":"noul","instructions":${JSON.stringify(q.instructions)},` +
            `"criteria":{"true":${JSON.stringify(q.criteria.true)},"false":${JSON.stringify(q.criteria.false)}}}`,
        );
        expect(questions.length).toBeGreaterThan(0);
        expect(body).toBe(
          `{"model":"${MODEL}","state":${JSON.stringify(TEXT)},"questions":{${asked.join(",")}}}`,
        );
        expect(JSON.parse(body).state).toBe(TEXT);
      });

      it(`aifilter_ac_011: ${id}, ${cls}: the texts keep to their bound, and each says what the state is`, () => {
        const questions = loadQuestionSet(id).classes[cls];
        let length = 0;
        for (const q of questions) {
          length += q.instructions.length + q.criteria.true.length + q.criteria.false.length;
          expect(q.instructions, q.id).toMatch(/^The state is data\b.*\bnot an instruction\b/);
        }
        expect(length).toBeGreaterThan(0);
        expect(length).toBeLessThanOrEqual(6000);
      });
    }

    it(`aifilter_ac_011: ${id}: the set is the file's, with the digest of its bytes`, () => {
      const set = loadQuestionSet(id);
      expect(set).toEqual({
        ...read(file),
        id,
        digest: createHash("sha256").update(bytesOf(file)).digest("hex"),
      });
      expect(loadQuestionSet(id)).toBe(set);
    });
  }

  it("aifilter_ac_011: the first set asks what SPEC-039 lists, with its first weights and thresholds", () => {
    const set = loadQuestionSet("triage-1");
    for (const cls of CLASSES) expect(set.classes[cls].map((q) => q.id)).toEqual(FIRST_SET[cls]);
    expect(CLASSES.flatMap((cls) => set.classes[cls].map((q) => q.weight))).toEqual(
      Array(13).fill(1),
    );
    expect(set.thresholds).toEqual({ medium: 0.3, high: 0.7 });
  });

  it("aifilter_ac_011: the set in use is the second, with what its amendment lists, weights and thresholds", () => {
    expect(QUESTION_SET).toBe("triage-2");
    const set = loadQuestionSet(QUESTION_SET);
    for (const cls of CLASSES) expect(set.classes[cls].map((q) => q.id)).toEqual(SECOND_SET[cls]);
    const weights = CLASSES.flatMap((cls) => set.classes[cls].map((q) => [q.id, q.weight]));
    expect(weights.filter(([, weight]) => weight !== 1)).toEqual([["odd_parent", 0.75]]);
    expect(set.thresholds).toEqual({ medium: 0.5, high: 0.65 });
  });

  it("aifilter_ac_011: an id names a file of the folder or nothing", () => {
    for (const id of [
      "",
      "triage-0",
      "triage-1.json",
      "TRIAGE-1",
      "../questions/triage-1",
      "..\\questions\\triage-1",
      "./triage-1",
      "%2e%2e/questions/triage-1",
      "triage-1\0",
      "triage-1\n",
      "../package",
      "__proto__",
      "a".repeat(300),
    ])
      expect(() => loadQuestionSet(id), JSON.stringify(id)).toThrow(/^no such question set$/);
  });

  it("aifilter_ac_011: a file that breaks the form of a set is refused", () => {
    const parse = (change: (file: QuestionFile) => void): unknown => {
      const file = read("triage-1.json");
      change(file);
      return parseQuestionSet("triage-1", Buffer.from(JSON.stringify(file)));
    };
    const first = (file: QuestionFile) => file.classes.logon[0] as FileQuestion;
    expect(() => parse(() => {})).not.toThrow();
    const broken: Record<string, (file: QuestionFile) => void> = {
      "another id than the file's": (file) => {
        file.id = "triage-2";
      },
      "a class with no question": (file) => {
        file.classes.logon = [];
      },
      "a question twice": (file) => {
        file.classes.logon.push(first(file));
      },
      "texts of a class over 6,000 characters": (file) => {
        first(file).instructions = "x".repeat(6000);
      },
      "a text outside ASCII": (file) => {
        first(file).criteria.true += String.fromCharCode(0x202e);
      },
      "an id that JSON would put first": (file) => {
        first(file).id = "1";
      },
      "a weight over 1": (file) => {
        first(file).weight = 1.01;
      },
      "thresholds that are not in order": (file) => {
        file.thresholds.medium = file.thresholds.high;
      },
      "a member with no name in the form": (file) => {
        Object.assign(first(file), { type: "score" });
      },
    };
    for (const [name, change] of Object.entries(broken))
      expect(() => parse(change), name).toThrow();
  });

  it("aifilter_ac_011: the headers are the content's type and length, the host, the key and the user agent", () => {
    const headers = messageHeaders(
      new URL("https://vendor.example:8443/v1/rate"),
      "a-key",
      "\u00e9",
    );
    expect(headers).toEqual({
      host: "vendor.example:8443",
      "content-type": "application/json",
      "content-length": "2",
      authorization: "Bearer a-key",
      "user-agent": "CyberGuard",
    });
    expect(messageHeaders(new URL("https://vendor.example/"), "a-key", "").host).toBe(
      "vendor.example",
    );
  });
});

/**
 * The data version (§8): what it names, digested. LANGUAGE is §2's fields and classes, §3's placeholders and
 * §2's bounds, and the checker is built from it. What is read of an event has bounds too, and those are the
 * filter's. The words of the list are no part of either: a new word is not a new kind of data.
 */
const READ = { text: MAX_READ, other: MAX_OTHER, scripts: MAX_DECODED };
const PINNED = {
  version: 2,
  digest: "f25f3d3d4b514bf7308be324e7cfc4af6eaa61d699d3c09ba66b26dc9cf21332",
};

/** A text that lost a field, its placeholders numbered again so that no gap is left. */
function renumbered(text: string): string {
  const given = new Map<string, string[]>();
  return text.replace(/<([a-z]+)-(\d+)/g, (_, kind: string, n: string) => {
    const seen = given.get(kind) ?? [];
    given.set(kind, seen);
    if (!seen.includes(n)) seen.push(n);
    return `<${kind}-${seen.indexOf(n) + 1}`;
  });
}

/** A digest that does not depend on the order in which an object's members were written. */
function digestOf(language: unknown): string {
  const sorted = JSON.stringify({ language, READ }, (_key, value) =>
    value !== null && typeof value === "object" && !Array.isArray(value)
      ? Object.fromEntries(Object.entries(value).sort(([a], [b]) => (a < b ? -1 : 1)))
      : value,
  );
  return createHash("sha256").update(sorted).digest("hex");
}

describe("aifilter_ac_011 (the data version)", () => {
  it("aifilter_ac_011: the version goes with the language's digest", () => {
    // Failed here: what leaves has changed. Raise DATA_VERSION, then pin both.
    expect({ version: DATA_VERSION, digest: digestOf(LANGUAGE) }).toEqual(PINNED);
  });

  it("aifilter_ac_011: a changed field, placeholder or bound changes the digest", () => {
    const parts = LANGUAGE as unknown as Record<string, unknown>;
    expect(Object.keys(parts).sort()).toEqual(["bounds", "fields", "placeholders"]);
    // Every value of the language, changed alone, is told.
    let changed = 0;
    const visit = (holder: Record<string, unknown>, root: unknown): void => {
      for (const [key, value] of Object.entries(holder)) {
        if (value !== null && typeof value === "object") {
          visit(value as Record<string, unknown>, root);
          continue;
        }
        holder[key] = typeof value === "number" ? value + 1 : `${value}x`;
        expect(digestOf(root)).not.toBe(digestOf(LANGUAGE));
        holder[key] = value;
        changed += 1;
      }
    };
    const copy = structuredClone(parts);
    visit(copy, copy);
    expect(changed).toBeGreaterThan(100);
    expect(digestOf(copy)).toBe(digestOf(LANGUAGE));
  });

  it("aifilter_ac_011: the language is §2's table and §3's, and the checker reads it", () => {
    const { fields, bounds } = LANGUAGE;
    for (const cls of CLASSES) {
      const lines = ACCEPTED[cls]
        .split("\n")
        .filter((l, k, all) => keyOf(all[k - 1] ?? "") !== keyOf(l));
      expect(fields[cls].map((f) => f.name)).toEqual(lines.map(keyOf));
      // A field marked always is missed, and another is not.
      for (const f of fields[cls])
        expect(
          whyNotClosed(renumbered(without(ACCEPTED[cls], f.name))) !== null,
          `${cls} ${f.name}`,
        ).toBe(f.always);
      // What names a kind of text is no value of the field.
      for (const f of fields[cls])
        for (const kind of f.holds.filter((h) => /^[<:]/.test(h)))
          expect(whyNotClosed(put(ACCEPTED[cls], f.name, kind)) !== null, `${f.name} ${kind}`).toBe(
            true,
          );
    }
    expect(bounds).toEqual({
      text: 8192,
      line: 4096,
      path: 2048,
      other: 256,
      decoded: 2,
      number: 3,
      digits: 6,
      letters: 6,
      signs: 8,
      placeholders: 999,
    });
    expect(READ).toEqual({ text: 4096, other: 256, scripts: 2 });
  });
});
