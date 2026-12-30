/**
 * The evaluation's tool (SPEC-039 Amendment 2026-12-29; README.md beside this file). It is run from the
 * repository by a person, and no image carries it.
 *
 *   ./node_modules/.bin/tsx evaluate/index.ts <command> ...
 */
import { randomUUID } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { parseArgs } from "node:util";
import { ownDigests } from "../src/evaluation/digests.js";
import { RECORD_FILE } from "../src/evaluation/index.js";
import { QUESTION_SET, loadQuestionSet } from "../src/message/index.js";
import { LIMITS } from "../src/sender/limits.js";
import type { Stores } from "../test/stores/helpers/backends.js";
import { CONTRACT, type ExamTerms, acceptedIn, lacksOfEvents, lacksOfHours } from "./exam.js";
import { firstCall } from "./first-call.js";
import {
  type Attacks,
  type Deceiver,
  PARTS,
  type Part,
  loadAttacks,
  loadDeceivers,
} from "./forms.js";
import { Ledger, MOST_REQUESTS, MOST_TOKENS } from "./ledger.js";
import {
  type ExamOver,
  type Over,
  type Recipient,
  overAttacks,
  overHour,
  overTexts,
} from "./over.js";
import { mayTakeRecorded, mayTakeUnfiltered, readRecipient } from "./recipient.js";
import { readByItsOwner, readRecording } from "./recording.js";
import { Refusal, WrongArgument, nameOf } from "./refusal.js";
import { type Price, judge, makeReport, withWeights, writeRecord, writeReport } from "./report.js";
import { KINDS, type Kind, Results, RunResults } from "./results.js";
import { type Place, run, writeMarked, writeTexts } from "./run.js";
import { WAITS, type Waits } from "./service.js";

const RECIPIENT =
  "--address <url> --model <name> --key-file <file> --ledger <file> [--ca-file <pem>] [--most-requests <n>] [--most-tokens <n>]";
const USAGE = {
  "first-call": `first-call ${RECIPIENT}`,
  texts: "texts --recording <folder>...",
  run: `run --part tune|exam --of ${KINDS.join(",")} --out <folder> ${RECIPIENT} [--most-per-minute <n>] [--recording <folder>...] [--events <folder>] [--without <file>]`,
  report:
    "report --part tune|exam --out <folder> --ledger <file> [--weights <file>] [--price-in <USD> --price-out <USD>] [--recording <folder>...]",
  record: "record --out <folder> --ledger <file> [--without <file>]",
} as const;
type Command = keyof typeof USAGE;

/** What a test gives in the place of the computer's. The program gives `print` alone, and no argument of
 *  it names another. */
export interface World {
  print(line: string): void;
  /** Stores that run already; without them the tool starts its own, and ends them. */
  stores?: Stores;
  startStores?: () => Promise<{ stores: Stores; stop(): Promise<void> }>;
  waits?: Waits;
  /** Where the record goes; the programs read one place. */
  recordFile?: string | URL;
  /** Hosts that may take a recorded hour beside the owner's. */
  recordedHosts?: readonly string[];
  /** What an exam must be over. */
  exam?: ExamTerms;
}

const TEXT = { type: "string" } as const;
const OPTIONS = {
  address: TEXT,
  model: TEXT,
  "key-file": TEXT,
  "ca-file": TEXT,
  ledger: TEXT,
  "most-requests": TEXT,
  "most-tokens": TEXT,
  "most-per-minute": TEXT,
  part: TEXT,
  of: TEXT,
  out: TEXT,
  events: TEXT,
  weights: TEXT,
  without: TEXT,
  "price-in": TEXT,
  "price-out": TEXT,
  recording: { type: "string", multiple: true },
} as const;
type Name = keyof typeof OPTIONS;

const TO_ASK: Name[] = [
  "address",
  "model",
  "key-file",
  "ca-file",
  "ledger",
  "most-requests",
  "most-tokens",
];
const TAKES: Record<Command, readonly Name[]> = {
  "first-call": TO_ASK,
  texts: ["recording"],
  run: [...TO_ASK, "most-per-minute", "part", "of", "out", "events", "recording", "without"],
  report: ["part", "out", "ledger", "weights", "price-in", "price-out", "recording"],
  record: ["out", "ledger", "without"],
};

/** The arguments of a command. What is wrong is said by the option's name: a value can be a key that
 *  somebody pasted in the wrong place. */
class Arguments {
  private readonly values: Partial<Record<Name, string | string[]>>;

  constructor(
    readonly command: Command,
    argv: readonly string[],
  ) {
    let parsed: { values: Partial<Record<Name, string | string[]>>; positionals: string[] };
    try {
      parsed = parseArgs({ args: [...argv], options: OPTIONS, allowPositionals: true });
    } catch {
      throw new WrongArgument("an argument is not known, or lacks its value");
    }
    this.values = parsed.values;
    for (const name of Object.keys(parsed.values) as Name[]) {
      if (!TAKES[command].includes(name)) {
        throw new WrongArgument(`\`${command}\` does not take --${name}`);
      }
    }
    // `--recording <folder>...`: the folders after the first are the option's too.
    this.folders = [...((this.values.recording as string[] | undefined) ?? [])];
    if (parsed.positionals.length > 0) {
      if (this.folders.length === 0) throw new WrongArgument("a value stands with no option");
      this.folders.push(...parsed.positionals);
    }
  }

  readonly folders: string[];

  maybe(name: Exclude<Name, "recording">): string | undefined {
    return this.values[name] as string | undefined;
  }
  must(name: Exclude<Name, "recording">): string {
    const value = this.maybe(name);
    if (value === undefined || value === "") throw new WrongArgument(`--${name} is missing`);
    return value;
  }
  number(name: Exclude<Name, "recording">, form: RegExp): number | undefined {
    const value = this.maybe(name);
    if (value === undefined) return undefined;
    if (!form.test(value)) throw new WrongArgument(`--${name} is not a number that it takes`);
    return Number(value);
  }
  part(): Part {
    const part = this.must("part");
    const known = PARTS.find((p) => p === part);
    if (known === undefined) throw new WrongArgument(`--part is one of ${PARTS.join(", ")}`);
    return known;
  }
  kinds(): Set<Kind> {
    const kinds = this.must("of").split(",");
    if (!kinds.every((k): k is Kind => (KINDS as readonly string[]).includes(k))) {
      throw new WrongArgument(`--of takes ${KINDS.join(", ")}, with a comma between them`);
    }
    return new Set(kinds);
  }
  /** Whom to ask, and the ledger's own ceiling or a lower one. */
  recipient() {
    return readRecipient({
      address: this.must("address"),
      model: this.must("model"),
      keyFile: this.must("key-file"),
      caFile: this.maybe("ca-file"),
    });
  }
  /** The vendor's own pace, when it takes fewer than the sender's limit. */
  perMinute(): number | undefined {
    const given = this.number("most-per-minute", /^\d{1,9}$/);
    if (given !== undefined && (given < 1 || given > LIMITS.perMinute)) {
      throw new WrongArgument(`--most-per-minute goes from 1 to ${LIMITS.perMinute}`);
    }
    return given;
  }
  ledger(create: boolean): Ledger {
    const most = (name: "most-requests" | "most-tokens", ceiling: number): number | undefined => {
      const given = this.number(name, /^\d{1,9}$/);
      if (given !== undefined && given > ceiling) {
        throw new WrongArgument(`--${name} can only be lower than ${ceiling}`);
      }
      return given;
    };
    return Ledger.open(resolve(this.must("ledger")), {
      create,
      mostRequests: most("most-requests", MOST_REQUESTS),
      mostTokens: most("most-tokens", MOST_TOKENS),
    });
  }
}

const SIGNALS = ["SIGINT", "SIGTERM"] as const;

/** The stores of the tests, for as long as `work` lasts. A signal ends the work first and then the
 *  containers; a second one ends the program, and Docker's reaper takes the containers. */
async function withStores(world: World, work: (place: Place) => Promise<void>): Promise<void> {
  let why: string | null = null;
  const interrupt = (): void => {
    why = "it was interrupted";
    for (const signal of SIGNALS) process.removeListener(signal, interrupt);
    world.print("stopping: what is on its way, and then the containers");
  };
  for (const signal of SIGNALS) process.once(signal, interrupt);
  const ended = (): string | null => why;
  const run = async (stores: Stores): Promise<void> => {
    const now = ended();
    if (now !== null) throw new Refusal(now);
    await work({ stores, waits: world.waits ?? WAITS, say: world.print, ended });
  };
  try {
    if (world.stores !== undefined) return await run(world.stores);
    world.print("starting PostgreSQL and ClickHouse");
    const start =
      world.startStores ?? (await import("../test/stores/helpers/backends.js")).startStores;
    const { stores, stop } = await start();
    try {
      await run(stores);
    } finally {
      await stop();
    }
  } finally {
    for (const signal of SIGNALS) process.removeListener(signal, interrupt);
  }
}

const which = (i: number, of: readonly string[]): string => `recording ${i + 1} of ${of.length}`;

function eventsOf<T>(name: string, folder: string | undefined, load: (at: URL) => T): T {
  const at =
    folder === undefined
      ? new URL("./events/", import.meta.url)
      : pathToFileURL(`${resolve(folder)}/`);
  if (!existsSync(new URL(name, at)))
    throw new Refusal(`there is no ${name}: its events are not written yet`);
  try {
    return load(at);
  } catch {
    throw new Refusal(`${name} does not have the form of forms.ts: check-forms.ts says where`);
  }
}

const COMMANDS: Record<Command, (args: Arguments, world: World) => Promise<number>> = {
  async "first-call"(args, { print }) {
    const settings = args.recipient();
    const ledger = args.ledger(true);
    // A name written wrong would begin another count.
    if (ledger.spent.requests === 0) print("the ledger is new: the evaluation's count begins at 0");
    try {
      const good = await firstCall(settings, ledger, print);
      return good ? 0 : 1;
    } finally {
      ledger.close();
    }
  },

  async texts(args, world) {
    if (args.folders.length === 0) throw new WrongArgument("--recording is missing");
    const recordings = args.folders.map((dir, i) => readRecording(dir, which(i, args.folders)));
    await withStores(world, (place) => writeTexts(recordings, place));
    world.print("nothing was sent. Whoever used the computer reads each file before `run`");
    return 0;
  },

  async run(args, world) {
    const part = args.part();
    const kinds = args.kinds();
    const { folders } = args;
    // Before anything is read or opened: what each kind may not be asked with.
    if (kinds.has("unfiltered") && folders.length > 0) {
      throw new WrongArgument(
        "a recorded hour is never asked without the filter: run `unfiltered` with no --recording",
      );
    }
    if (part === "exam" && kinds.has("unfiltered")) {
      throw new WrongArgument(
        "`unfiltered` asks tune's attacks alone: the exam's are of somebody's computers",
      );
    }
    if (part === "exam" && folders.length === 0) {
      throw new WrongArgument(
        "an exam names all that it is over in each of its runs, whatever it asks: --recording is missing",
      );
    }
    if (part === "tune" && args.maybe("without") !== undefined) {
      throw new WrongArgument("--without is the owner's word for an exam, and tune needs none");
    }
    if (part === "tune" && kinds.has("ordinary") !== folders.length > 0) {
      throw new WrongArgument("`ordinary` and --recording go together");
    }
    if (kinds.has("steady") && part !== "tune") {
      throw new WrongArgument("`steady` asks tune's texts again, and never the exam's");
    }
    const settings = args.recipient();
    const perMinute = args.perMinute();
    if (folders.length > 0 && !mayTakeRecorded(settings.address, world.recordedHosts)) {
      throw new Refusal(
        "a recorded hour goes to OVHcloud's hosted models or to TensorX alone: another recipient needs its owner's word",
      );
    }
    const all = part === "exam";
    const needsForms =
      all || kinds.has("attacks") || kinds.has("deceived") || kinds.has("unfiltered");
    const forms: Attacks = needsForms
      ? eventsOf(`${part}-attacks.json`, args.maybe("events"), (at) => loadAttacks(part, at))
      : { part, attacks: [], beyond: [] };
    const needsTexts = all || kinds.has("deceived");
    const deceivers: Deceiver[] = needsTexts
      ? eventsOf(`${part}-texts.json`, args.maybe("events"), (at) => loadDeceivers(part, at))
      : [];
    const hours = folders.map((dir, i) => {
      const recording = readRecording(dir, which(i, folders));
      const read = readByItsOwner(recording, which(i, folders));
      return { recording, read, seen: overHour(recording) };
    });

    if (kinds.has("unfiltered") && !mayTakeUnfiltered(settings.address)) {
      throw new Refusal("nothing goes to TensorX without the filter: its terms forbid it");
    }

    const terms = world.exam ?? CONTRACT;
    const ledger = args.ledger(false);
    try {
      if (!ledger.hasCalled(settings)) {
        throw new Refusal(
          "the first call of this address and this model has not been answered: it goes before anything else",
        );
      }
      const { address, model } = settings;
      const of = {
        attacks: overAttacks(forms),
        texts: overTexts(deceivers),
        hours: hours.map(({ seen }) => seen),
      };
      const out = resolve(args.must("out"));
      const results =
        part === "exam"
          ? await examIn(
              out,
              { ...of, recipient: { address, model }, version: ownDigests() },
              ledger,
              terms,
              acceptedIn(args.maybe("without"), terms),
            )
          : tuneIn(
              out,
              settings,
              {
                ...(needsForms && { attacks: of.attacks }),
                ...(needsTexts && { texts: of.texts }),
                ...(hours.length > 0 && { hours: of.hours }),
              },
              ledger,
            );
      const without = await terms.without(forms);
      await withStores(world, (place) =>
        run(
          {
            part,
            kinds,
            settings,
            perMinute,
            ledger,
            results,
            attacks: forms.attacks,
            beyond: forms.beyond,
            without,
            deceivers,
            hours,
          },
          place,
        ),
      );
    } finally {
      const { requests, tokens } = ledger.spent;
      ledger.close();
      world.print(
        `the ledger: ${requests} of ${MOST_REQUESTS} requests, ${tokens} of ${MOST_TOKENS} tokens`,
      );
    }
    return 0;
  },

  async report(args, world) {
    const part = args.part();
    const out = resolve(args.must("out"));
    const file = args.maybe("weights");
    if (file !== undefined && part === "exam") {
      throw new WrongArgument("other weights are tried over tune: an exam judges the tree's");
    }
    args.must("ledger");
    const MONEY = /^\d{1,4}(?:\.\d{1,6})?$/;
    const [input, output] = [args.number("price-in", MONEY), args.number("price-out", MONEY)];
    if ((input === undefined) !== (output === undefined)) {
      throw new WrongArgument("--price-in and --price-out go together");
    }
    const price: Price | undefined =
      input === undefined || output === undefined ? undefined : { input, output };
    if (!existsSync(out)) throw new Refusal("there is no such folder of results");
    const tree = loadQuestionSet(QUESTION_SET);
    const set = file === undefined ? undefined : withWeights(tree, readText(file, "the weights"));
    const results = new Results(out, part);
    const ledger = args.ledger(false);
    try {
      const report = makeReport(results, ledger, { set, price });
      judge(results, report, ledger);
      world.print(writeReport(out, report));
      if (part === "exam" && !report.final && args.folders.length > 0) {
        throw new Refusal(
          "the texts of an exam that were rated are named when its report is final",
        );
      }
    } finally {
      ledger.close();
    }
    if (args.folders.length > 0) {
      const hours = args.folders.map((dir, i) => {
        const recording = readRecording(dir, which(i, args.folders));
        return { recording, read: readByItsOwner(recording, which(i, args.folders)) };
      });
      const marked = writeMarked(results, set ?? tree, hours);
      world.print(`${marked} texts rated medium or high are named in their own recording's folder`);
    }
    return 0;
  },

  async record(args, world) {
    const out = resolve(args.must("out"));
    const ledger = args.ledger(false);
    try {
      const terms = world.exam ?? CONTRACT;
      const accepted = acceptedIn(args.maybe("without"), terms);
      await writeRecord(out, world.recordFile ?? RECORD_FILE, ledger, terms, accepted);
    } finally {
      ledger.close();
    }
    world.print("the exam's record is written: services/ai/evaluation.json");
    return 0;
  },
};

/**
 * The folder of an exam that begins, or that goes on (point 4). One that began is fixed, judged or not. One
 * that could give no record does not begin: it would be spent for nothing.
 */
async function examIn(
  out: string,
  over: ExamOver,
  ledger: Ledger,
  terms: ExamTerms,
  accepted: readonly string[],
): Promise<RunResults> {
  const { here } = new Results(out, "exam");
  const why = ledger.whyNoExam(over, here);
  if (why !== null) throw new Refusal(`this is no exam to ask: ${why}`);
  if (here.id !== null) return RunResults.open(out, "exam", over.recipient, over, here.id);

  const lacks = [...(await lacksOfEvents(over, terms, accepted)), ...lacksOfHours(over.hours)];
  if (lacks.length > 0) {
    throw new Refusal(
      ["no record could come of this exam:", ...lacks.map((lack) => `- ${lack}`)].join("\n"),
    );
  }
  const id = randomUUID();
  const results = RunResults.open(out, "exam", over.recipient, over, id);
  ledger.beginsExam({ id, folder: results.here.folder }, over);
  return results;
}

function tuneIn(out: string, to: Recipient, over: Over, ledger: Ledger): RunResults {
  const why = ledger.whyNoTune(over);
  if (why !== null) throw new Refusal(`tune cannot be asked this: ${why}`);
  const results = RunResults.open(out, "tune", to, over);
  ledger.tunes(over);
  return results;
}

function readText(file: string, what: string): string {
  try {
    return readFileSync(file, "utf8");
  } catch {
    throw new Refusal(`the file of ${what} cannot be read`);
  }
}

const isCommand = (name: string | undefined): name is Command =>
  name !== undefined && Object.hasOwn(USAGE, name);

/** Runs one command. 0: done. 1: refused or ended before its end. 2: the arguments make none. */
export async function main(argv: readonly string[], world: World): Promise<number> {
  const [command, ...rest] = argv;
  const use = (names: readonly Command[]) =>
    world.print(
      ["usage:", ...names.map((name) => `  tsx evaluate/index.ts ${USAGE[name]}`)].join("\n"),
    );
  if (!isCommand(command)) {
    use(Object.keys(USAGE) as Command[]);
    return 2;
  }
  try {
    return await COMMANDS[command](new Arguments(command, rest), world);
  } catch (e) {
    if (e instanceof WrongArgument) {
      world.print(`${command}: ${e.message}`);
      use([command]);
      return 2;
    }
    // Of an error that is not the tool's own, its name: the message can quote an event or a path.
    world.print(`${command}: ended: ${e instanceof Refusal ? e.message : nameOf(e)}`);
    return 1;
  }
}

if (fileURLToPath(import.meta.url).toLowerCase() === resolve(process.argv[1] ?? "").toLowerCase()) {
  process.exitCode = await main(process.argv.slice(2), {
    print: (line) => void process.stdout.write(`${line}\n`),
  });
}
