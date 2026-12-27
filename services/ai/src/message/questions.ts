/**
 * The question sets (SPEC-038 §Data contracts §6): files of `questions/`, each with the questions of
 * the three classes. What each question asks is SPEC-039 §Operational §4's.
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { z } from "zod";
import type { EventClass } from "../filter/index.js";

export interface Question {
  id: string;
  instructions: string;
  criteria: { true: string; false: string };
  /** From 0 to 1 (SPEC-039 §Operational §4). */
  weight: number;
}

/** A file of `questions/`, named by its id. */
export interface QuestionSet {
  id: string;
  /** Below `medium` a rating is low; below `high`, medium. */
  thresholds: { medium: number; high: number };
  classes: Record<EventClass, Question[]>;
  /** The SHA-256 of the file's bytes, in hexadecimal. */
  digest: string;
}

/** From `src/message/` and from `dist/message/` alike. */
const FOLDER = new URL("../../questions/", import.meta.url);

/** All the texts of a class together. */
const MAX_CLASS_CHARACTERS = 6000;

/** No dot, slash, percent sign or blank, so an id is a file's name in the folder and nothing else. */
const SET_ID = /^[a-z][a-z0-9-]{0,63}$/;

const text = z
  .string()
  .min(1)
  .regex(/^[\x20-\x7e]*$/);

const questionSchema = z.strictObject({
  // It begins with a letter: a key made of digits would move to the front of the message's questions.
  id: z.string().regex(/^[a-z][a-z0-9_]{0,63}$/),
  instructions: text,
  criteria: z.strictObject({ true: text, false: text }),
  weight: z.number().min(0).max(1),
});

const classSchema = z
  .array(questionSchema)
  .min(1)
  .refine((qs) => new Set(qs.map((q) => q.id)).size === qs.length, "a question comes twice")
  .refine(
    (qs) =>
      qs.reduce(
        (n, q) => n + q.instructions.length + q.criteria.true.length + q.criteria.false.length,
        0,
      ) <= MAX_CLASS_CHARACTERS,
    `the texts of a class pass ${MAX_CLASS_CHARACTERS} characters`,
  );

const setSchema = z.strictObject({
  id: z.string(),
  thresholds: z
    .strictObject({ medium: z.number().min(0).max(1), high: z.number().min(0).max(1) })
    .refine((t) => t.medium < t.high, "the thresholds are not in order"),
  classes: z.strictObject({ process: classSchema, network: classSchema, logon: classSchema }),
});

/** A set of the bytes of a file, or an error that names what is wrong with it. */
export function parseQuestionSet(id: string, bytes: Uint8Array): QuestionSet {
  const set = setSchema.parse(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)));
  if (set.id !== id) throw new Error("the question set's id is not its file's name");
  return { ...set, digest: createHash("sha256").update(bytes).digest("hex") };
}

const loaded = new Map<string, QuestionSet>();

/** The set of that id, read once, or an error when the image has none. */
export function loadQuestionSet(id: string): QuestionSet {
  const known = loaded.get(id);
  if (known !== undefined) return known;
  if (!SET_ID.test(id)) throw new Error("no such question set");
  let bytes: Buffer;
  try {
    bytes = readFileSync(new URL(`${id}.json`, FOLDER));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") throw new Error("no such question set");
    throw error;
  }
  const set = parseQuestionSet(id, bytes);
  loaded.set(id, set);
  return set;
}
