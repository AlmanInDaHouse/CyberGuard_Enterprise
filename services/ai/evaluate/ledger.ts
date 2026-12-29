/**
 * The evaluation's own ceiling (SPEC-039 Amendment 2026-12-29, point 6): the vendor's account has none.
 * Each request is written in a file, and flushed to the disk, before it leaves. The file is one for the
 * whole evaluation, whatever the number of runs. It holds sizes, tokens, kinds and times, whom the first
 * calls were made to, what the parts were asked over, in digests, and an exam's figures (point 4). It
 * holds no text.
 */
import {
  closeSync,
  existsSync,
  fsyncSync,
  ftruncateSync,
  openSync,
  readFileSync,
  unlinkSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { z } from "zod";
import {
  type ExamOver,
  type HourSeen,
  type Over,
  type Recipient,
  examOverSchema,
  hourSeen,
  overSchema,
  recipientSchema,
  shared,
  whatDiffers,
} from "./over.js";
import { outsideRepositories } from "./places.js";
import { Refusal } from "./refusal.js";

/** For the whole evaluation. The arguments can only give less. */
export const MOST_REQUESTS = 15_000;
export const MOST_TOKENS = 30_000_000;

/** So few bytes a token: more tokens than the vendor will count, so that the eight requests on their way
 *  do not pass the ceiling together. The vendor's own count takes the estimate's place. */
const BYTES_A_TOKEN = 3;
export const estimateOf = (bytes: number): number => Math.ceil(bytes / BYTES_A_TOKEN);

export const FIRST_CALL = "first-call";
/** What an answered request ends with; any other word is why it was not. */
export const ANSWERED = "answered";

const whole = z.number().int().min(0);
const at = z.iso.datetime();
/** Where an exam is: the name that its folder holds, and a digest of the folder's own place. */
const hereSchema = z.strictObject({ id: z.uuid(), folder: z.string().regex(/^[0-9a-f]{16}$/) });
export type Here = z.infer<typeof hereSchema>;
const figuresSchema = z.record(z.string(), z.record(z.string(), whole));

const lineSchema = z.union([
  z.strictObject({
    n: whole,
    at,
    kind: z.string(),
    bytes: whole,
    estimate: whole,
    /** Of a first call alone (point 8). */
    to: recipientSchema.optional(),
  }),
  z.strictObject({
    n: whole,
    at,
    outcome: z.string(),
    input: whole.nullable(),
    output: whole.nullable(),
  }),
  /** `tune` is asked over these. */
  z.strictObject({ at, begins: z.literal("tune"), over: overSchema }),
  /** `tune` was asked all the acts of these hours. */
  z.strictObject({ at, asked: z.literal("tune"), hours: z.array(hourSeen) }),
  /** An exam begins, once, and is of these from then on. */
  z.strictObject({ at, begins: z.literal("exam"), here: hereSchema, over: examOverSchema }),
  /** An exam's report was final, with these figures. */
  z.strictObject({ at, judged: z.uuid(), reached: z.boolean(), figures: figuresSchema }),
]);
type Line = z.infer<typeof lineSchema>;

export interface Entry {
  kind: string;
  estimate: number;
  to?: Recipient;
  /** `null` while nobody knows: the run was cut with it on its way. */
  outcome: string | null;
  usage: Usage | null;
}
export interface Usage {
  input: number;
  output: number;
}
const tokensOf = ({ usage, estimate }: Entry): number =>
  usage === null ? estimate : usage.input + usage.output;

export interface Taken {
  /** What came of the request, and the tokens that the vendor counted, or `null`. */
  settle(outcome: string, usage: Usage | null): void;
}

export interface BegunExam {
  here: Here;
  over: ExamOver;
  /** The figures that it was judged with, as text, or `null`. */
  figures: string | null;
}

/** What a ledger says: its requests by their number, and what the parts were asked over. */
class Account {
  readonly entries = new Map<number, Entry>();
  readonly tuned: Over[] = [];
  readonly askedHours: HourSeen[] = [];
  readonly exams: BegunExam[] = [];

  add(line: Line): void {
    if ("estimate" in line) {
      const { kind, estimate, to } = line;
      this.entries.set(line.n, { kind, estimate, to, outcome: null, usage: null });
    } else if ("outcome" in line) {
      const entry = this.entries.get(line.n);
      if (entry === undefined) throw new Error("an outcome of no request");
      entry.outcome = line.outcome;
      if (line.input !== null) entry.usage = { input: line.input, output: line.output ?? 0 };
    } else if ("asked" in line) this.askedHours.push(...line.hours);
    else if ("judged" in line) {
      const exam = this.exams.find((e) => e.here.id === line.judged);
      if (exam === undefined) throw new Error("a verdict of no exam");
      exam.figures = JSON.stringify(line.figures);
    } else if (line.begins === "tune") this.tuned.push(line.over);
    else this.exams.push({ here: line.here, over: line.over, figures: null });
  }

  get spent(): { requests: number; tokens: number } {
    const all = [...this.entries.values()];
    return { requests: all.length, tokens: all.reduce((n, e) => n + tokensOf(e), 0) };
  }
}

/**
 * What a ledger's file says. The last line may be half of one: the computer stopped while it was
 * written, so its request never left, or its estimate stands. Any other that cannot be read refuses the
 * file: a count that is not known is not zero. `length` is where the whole lines end.
 */
export function readLedger(text: string): { account: Account; length: number } {
  const length = text.lastIndexOf("\n") + 1;
  const account = new Account();
  for (const line of text.slice(0, length).split("\n").slice(0, -1)) {
    try {
      account.add(lineSchema.parse(JSON.parse(line)));
    } catch {
      throw new Refusal("the ledger has a line that cannot be read: nothing is sent");
    }
  }
  return { account, length: Buffer.byteLength(text.slice(0, length)) };
}

export interface LedgerOptions {
  /** Only `first-call` begins a ledger: a name written wrong would begin the count again. */
  create?: boolean;
  mostRequests?: number;
  mostTokens?: number;
}

export class Ledger {
  private readonly most: { requests: number; tokens: number };

  private constructor(
    private readonly fd: number,
    private readonly unlock: () => void,
    private readonly account: Account,
    /** Where the next line goes. */
    private end: number,
    options: LedgerOptions,
  ) {
    this.most = {
      requests: Math.min(MOST_REQUESTS, options.mostRequests ?? MOST_REQUESTS),
      tokens: Math.min(MOST_TOKENS, options.mostTokens ?? MOST_TOKENS),
    };
  }

  static open(file: string, options: LedgerOptions = {}): Ledger {
    outsideRepositories(file, "the ledger");
    if (!existsSync(file) && options.create !== true) {
      throw new Refusal("there is no such ledger: the first call begins it");
    }
    const unlock = lock(`${file}.lock`);
    try {
      if (!existsSync(file)) writeFileSync(file, "", { flag: "wx" });
      const { account, length } = readLedger(readFileSync(file, "utf8"));
      const fd = openSync(file, "r+");
      ftruncateSync(fd, length);
      return new Ledger(fd, unlock, account, length, options);
    } catch (e) {
      unlock();
      throw e;
    }
  }

  /** Every request, and the tokens that the vendor counted for each, or its estimate. */
  get spent(): { requests: number; tokens: number } {
    return this.account.spent;
  }
  /** The requests of some kinds, for the report. */
  entries(of: (kind: string) => boolean): Entry[] {
    return [...this.account.entries.values()].filter((e) => of(e.kind));
  }

  /** Whether a first call to that recipient was answered in SPEC-038's form (point 8). */
  hasCalled({ address, model }: Recipient): boolean {
    return this.entries((kind) => kind === FIRST_CALL).some(
      ({ to, outcome }) => outcome === ANSWERED && to?.address === address && to.model === model,
    );
  }

  /** Writes the request down, or `null` when it would pass the ceiling: then it must not leave. */
  take(kind: string, bytes: number, to?: Recipient): Taken | null {
    const { requests, tokens } = this.spent;
    const estimate = estimateOf(bytes);
    if (requests + 1 > this.most.requests || tokens + estimate > this.most.tokens) return null;
    const n = 1 + Math.max(0, ...this.account.entries.keys());
    this.write({ n, at: now(), kind, bytes, estimate, ...(to && { to }) });
    let settled = false;
    return {
      settle: (outcome, usage) => {
        if (settled) return;
        settled = true;
        const { input, output } = usage ?? { input: null, output: null };
        this.write({ n, at: now(), outcome, input, output });
      },
    };
  }

  /** `tune` is asked over these from now on: none of it judges. */
  tunes(over: Over): void {
    if (JSON.stringify(this.account.tuned.at(-1)) === JSON.stringify(over)) return;
    this.write({ at: now(), begins: "tune", over });
  }
  /** `tune` was asked these hours to their end. */
  tuned(hours: HourSeen[]): void {
    this.write({ at: now(), asked: "tune", hours });
  }
  get tunedHours(): readonly HourSeen[] {
    return this.account.askedHours;
  }

  beginsExam(here: Here, over: ExamOver): void {
    this.write({ at: now(), begins: "exam", here, over });
  }

  /**
   * The exam that began in that folder, for its report and its record. Another ledger knows of none, and a
   * copy of the folder is not where it began.
   */
  examIn(here: { id: string | null; folder: string }): BegunExam {
    if (here.id === null) throw new Refusal("no exam has begun in this folder of results");
    const exam = this.account.exams.find((e) => e.here.id === here.id);
    if (exam === undefined) {
      throw new Refusal("the exam of this folder did not begin in this ledger");
    }
    if (exam.here.folder !== here.folder) {
      throw new Refusal("this is not the folder where the exam began");
    }
    return exam;
  }

  /** An exam's figures were shown whole: it is judged with those, and with no others. */
  judged({ here: { id }, figures: before }: BegunExam, reached: boolean, figures: Figures): void {
    const said = JSON.stringify(figures);
    if (before === null) this.write({ at: now(), judged: id, reached, figures });
    else if (before !== said) {
      throw new Refusal("this exam was judged with other figures, and an exam is judged once");
    }
  }

  /**
   * Why an exam over these cannot be asked in that folder, or `null`. One that began goes on in its own
   * folder and over the very same, until it is judged. Any other must share nothing with one that began,
   * nor with what tune was asked.
   */
  whyNoExam(over: ExamOver, here: { id: string | null; folder: string }): string | null {
    for (const begun of this.account.exams) {
      const isHere = begun.here.id === here.id && begun.here.folder === here.folder;
      const some = shared(over, [begun.over]);
      if (begun.figures !== null) {
        if (some !== null) return `${some} were in an exam that was judged`;
        if (isHere) return "the exam in this folder was judged";
        continue;
      }
      const other = whatDiffers(begun.over, over);
      if (isHere) return other && `the exam in this folder began over ${other}`;
      if (other === null) return "it began in another folder of results, and goes on there alone";
      if (some !== null) return `${some} were in an exam that has begun`;
    }
    if (here.id !== null)
      return "the folder of results holds an exam that did not begin in this ledger";
    const some = shared(over, this.account.tuned);
    return some && `${some} were in tune`;
  }

  /** Why tune cannot be asked over these: they are of an exam that nobody has judged. */
  whyNoTune(over: Over): string | null {
    const open = this.account.exams.filter((e) => e.figures === null).map((e) => e.over);
    const some = shared(over, open);
    return some && `${some} are in an exam that has begun and was not judged`;
  }

  close(): void {
    closeSync(this.fd);
    this.unlock();
  }

  private write(line: Line): void {
    const bytes = Buffer.from(`${JSON.stringify(line)}\n`);
    writeSync(this.fd, bytes, 0, bytes.length, this.end);
    fsyncSync(this.fd);
    this.end += bytes.length;
    this.account.add(line);
  }
}

export type Figures = z.infer<typeof figuresSchema>;

const now = (): string => new Date().toISOString();

const isAlive = (pid: number): boolean => {
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return (e as NodeJS.ErrnoException).code === "EPERM";
  }
};

function create(file: string): boolean {
  try {
    writeFileSync(file, String(process.pid), { flag: "wx" });
    return true;
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "EEXIST") return false;
    throw e;
  }
}

/**
 * One process at a time counts. A lock whose process has ended is taken over, by one that holds a second
 * lock meanwhile, so that of two that see it at once only one does. Returns what gives it back.
 */
function lock(file: string): () => void {
  const held = new Refusal("another run holds the ledger");
  if (!create(file)) {
    const taking = `${file}.taking`;
    if (!create(taking)) throw held;
    try {
      const pid = Number(readFileSync(file, "utf8"));
      if (!Number.isInteger(pid) || pid <= 0 || isAlive(pid)) throw held;
      unlinkSync(file);
      if (!create(file)) throw held;
    } finally {
      unlinkSync(taking);
    }
  }
  return () => unlinkSync(file);
}
