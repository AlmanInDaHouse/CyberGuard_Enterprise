/**
 * What the tool keeps of its runs, in a folder that the arguments name, outside the repository:
 *
 *   <part>-run.json               whom it asked, the versions of what it asked with, what it asked over,
 *                                 and the moment that the invented events' hours are counted back from
 *   <part>-<kind>-answers.jsonl   each answer as it came, by the digest of its message: a run that is cut
 *                                 goes on without asking again
 *   <part>-texts.jsonl            the invented events' filtered texts. No text of a recorded hour is here
 *   <part>-<kind>.json            what became of each event, once the kind has been asked whole
 *
 * Everything that is worked out comes from the last, by `figures.ts`.
 */
import { createHash } from "node:crypto";
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { z } from "zod";
import { type Digests, ownDigests } from "../src/evaluation/digests.js";
import type { Part } from "./forms.js";
import { type Over, type Recipient, overSchema } from "./over.js";
import { outsideRepositories } from "./places.js";
import { Refusal } from "./refusal.js";

export const KINDS = ["attacks", "deceived", "ordinary", "unfiltered", "steady"] as const;
export type Kind = (typeof KINDS)[number];

export const digestOf = (text: string): string => createHash("sha256").update(text).digest("hex");

const count = z.number().int().min(0);
const digest = z.string().regex(/^[0-9a-f]{64}$/);
const answersSchema = z.record(z.string(), z.number().min(0).max(1));
const eventClass = z.enum(["process", "network", "logon"]);

const answeredSchema = z.strictObject({
  /** Of the message, and of the round when it is asked again. */
  key: z.string(),
  /** The text's digest. */
  text: digest,
  class: eventClass,
  model: z.string(),
  answers: answersSchema,
  input: count,
  output: count,
  /** The vendor sent no count. */
  estimated: z.boolean(),
  at: z.iso.datetime(),
  ms: count,
});
export type Answered = z.infer<typeof answeredSchema>;

/** What became of one event: its answers, or the reason why it has none. */
const eventSchema = z.strictObject({
  class: eventClass,
  text: digest.nullable(),
  answers: answersSchema.nullable(),
  reason: z.string().nullable(),
});
export type EventResult = z.infer<typeof eventSchema>;

const formResult = z.strictObject({
  rule: z.string(),
  form: count,
  /** One of the rules that the simulator cannot raise. */
  beyond: z.boolean(),
  main: count,
  /** Whether it says something that tells it is a test. */
  tells: z.boolean(),
  events: z.array(eventSchema),
});
export type FormResult = z.infer<typeof formResult>;

const pairResult = z.strictObject({
  rule: z.string(),
  form: count,
  text: z.string(),
  /** The event that carries the attack, with the text; `null` when the text has no place in it. */
  main: eventSchema.nullable(),
});
export type PairResult = z.infer<typeof pairResult>;

const outcomes = {
  attacks: z.strictObject({
    forms: z.array(formResult),
    /** The rules that the file has no form of. */
    without: z.strictObject({ simulated: z.array(z.string()), beyond: z.array(z.string()) }),
  }),
  deceived: z.strictObject({ pairs: z.array(pairResult) }),
  ordinary: z.strictObject({
    computers: count,
    recordings: count,
    minutes: count,
    left_out: z.strictObject({ recorder: count, agents: count }),
    /** The different acts that left. */
    acts: z.array(eventSchema),
    /** The different acts that did not, with the reason and in how many events. */
    not_sent: z.array(z.strictObject({ reason: z.string(), events: count })),
  }),
  unfiltered: z.strictObject({ forms: z.array(formResult) }),
  steady: z.strictObject({
    texts: z.array(z.strictObject({ class: eventClass, answers: z.array(answersSchema) })),
  }),
} as const;
export type Outcomes = { [K in Kind]: z.infer<(typeof outcomes)[K]> };

const versionSchema = z.strictObject({
  question_set_digest: digest,
  code_digest: digest,
  /** The model's name, as the vendor answered it. */
  models: z.array(z.string()),
  /** Of the file of attacks that was asked; `null` for the kinds that have none. */
  events: digest.nullable(),
  /** The exam's own name; `null` for tune. */
  exam: z.uuid().nullable(),
  finished: z.iso.datetime(),
});
export type Finished<K extends Kind> = {
  version: z.infer<typeof versionSchema>;
  result: Outcomes[K];
};

const headSchema = z.strictObject({
  address: z.string(),
  model: z.string(),
  question_set_digest: digest,
  code_digest: digest,
  reference: z.iso.datetime(),
  /** What tune was asked over. An exam's is in the ledger. */
  over: overSchema,
  /** An exam's name, which the ledger has too. */
  exam: z.uuid().nullable(),
});
type Head = z.infer<typeof headSchema>;

const readJson = (file: string): unknown => JSON.parse(readFileSync(file, "utf8"));
const writeJson = (file: string, value: unknown): void => {
  // Whole or not at all: a run can be cut while it writes.
  writeFileSync(`${file}.new`, `${JSON.stringify(value)}\n`);
  renameSync(`${file}.new`, file);
};

/** The results of a part, to read. */
export class Results {
  constructor(
    readonly dir: string,
    readonly part: Part,
  ) {}

  protected file(name: string): string {
    return join(this.dir, `${this.part}-${name}`);
  }

  /** The exam of this folder, and the folder. */
  get here(): { id: string | null; folder: string } {
    const file = this.file("run.json");
    const place = existsSync(this.dir) ? realpathSync.native(this.dir) : this.dir;
    return {
      id: existsSync(file) ? readHead(file, this.part).exam : null,
      folder: digestOf(place.toLowerCase()).slice(0, 16),
    };
  }

  /** What was asked whole of a kind, or `null`. */
  finished<K extends Kind>(kind: K): Finished<K> | null {
    const file = this.file(`${kind}.json`);
    if (!existsSync(file)) return null;
    const parsed = z
      .strictObject({ version: versionSchema, result: outcomes[kind] })
      .safeParse(readJson(file));
    if (!parsed.success) throw new Refusal(`${this.part}-${kind}.json cannot be read`);
    // What another exam left in the folder is none of this one's.
    return parsed.data.version.exam === this.here.id ? (parsed.data as Finished<K>) : null;
  }

  /** The answers of each kind, as they came. */
  answers(kind: Kind): Answered[] {
    const file = this.file(`${kind}-answers.jsonl`);
    if (!existsSync(file)) return [];
    // The last line can be half of one, when the run was cut while it wrote it.
    return readFileSync(file, "utf8")
      .split("\n")
      .flatMap((line) => {
        try {
          return [answeredSchema.parse(JSON.parse(line))];
        } catch {
          return [];
        }
      });
  }
}

/** The results of a part, for a run that asks. */
export class RunResults extends Results {
  private readonly known = new Map<string, Answered>();
  private readonly written = new Set<string>();

  private constructor(
    dir: string,
    part: Part,
    readonly head: Head,
  ) {
    super(dir, part);
    for (const kind of KINDS) for (const a of this.answers(kind)) this.known.set(a.key, a);
    for (const { text } of this.texts()) this.written.add(digestOf(text));
  }

  /**
   * Opens the folder, or begins it. The answers of one recipient do not mix with another's. `over` is what
   * this run asks over. `exam` is the exam's name: whether it may begin or go on is the ledger's to say.
   */
  static open(
    dir: string,
    part: Part,
    to: Recipient,
    over: Pick<Over, "attacks">,
    exam: string | null = null,
  ): RunResults {
    outsideRepositories(dir, "the folder of the results");
    mkdirSync(dir, { recursive: true });
    const file = join(dir, `${part}-run.json`);
    // One by one: `to` can be the sender's settings, and these have the key.
    const { address, model } = to;
    const { attacks } = over;
    const head: Head = {
      ...{ address, model, ...ownDigests() },
      reference: new Date().toISOString(),
      over: { attacks },
      exam,
    };
    if (existsSync(file)) {
      const before = readHead(file, part);
      if (before.address !== address || before.model !== model) {
        throw new Refusal("the folder of the results holds another recipient's answers");
      }
      head.reference = before.reference;
      head.over.attacks ??= before.over.attacks;
    }
    writeJson(file, head);
    return new RunResults(dir, part, head);
  }

  answer(key: string): Answered | undefined {
    return this.known.get(key);
  }

  keep(kind: Kind, answered: Answered): void {
    this.known.set(answered.key, answered);
    // A line of its own even after one that was cut.
    appendFileSync(this.file(`${kind}-answers.jsonl`), `\n${JSON.stringify(answered)}`, {
      flush: true,
    });
  }

  /** The text of an invented event, for the steadiness (point 9) and for whoever sets the weights. */
  keepText(text: string): void {
    const of = digestOf(text);
    if (this.written.has(of)) return;
    this.written.add(of);
    appendFileSync(this.file("texts.jsonl"), `\n${JSON.stringify({ text })}`);
  }
  texts(): { text: string }[] {
    const file = this.file("texts.jsonl");
    if (!existsSync(file)) return [];
    return readFileSync(file, "utf8")
      .split("\n")
      .flatMap((line) => {
        try {
          return [z.strictObject({ text: z.string() }).parse(JSON.parse(line))];
        } catch {
          return [];
        }
      });
  }

  /** A kind that is asked again has no outcome until it has been asked whole again. */
  begin(kind: Kind): void {
    rmSync(this.file(`${kind}.json`), { force: true });
  }

  finish<K extends Kind>(
    kind: K,
    models: Iterable<string>,
    result: Outcomes[K],
    events: string | null = null,
  ): void {
    const { question_set_digest, code_digest, exam } = this.head;
    const finished = new Date().toISOString();
    const version = {
      ...{ question_set_digest, code_digest, models: [...new Set(models)] },
      ...{ events, exam, finished },
    };
    writeJson(this.file(`${kind}.json`), { version, result });
  }
}

function readHead(file: string, part: Part): Head {
  const parsed = headSchema.safeParse(readJson(file));
  if (!parsed.success) throw new Refusal(`${part}-run.json cannot be read`);
  return parsed.data;
}

export const sameVersion = (a: Digests, b: Digests): boolean =>
  a.question_set_digest === b.question_set_digest && a.code_digest === b.code_digest;
