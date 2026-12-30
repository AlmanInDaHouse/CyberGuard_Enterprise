/**
 * The report of a part (SPEC-039 Amendment 2026-12-29, point 11), as JSON and as a page to read, and the
 * record of an exam that reached the bar. Of a recorded hour it holds counts alone.
 */
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";
import { ownDigests } from "../src/evaluation/digests.js";
import {
  type EvaluationRecord,
  type Figures,
  evaluationRecordSchema,
  missedFigure,
} from "../src/evaluation/record.js";
import { QUESTION_SET, type QuestionSet, loadQuestionSet } from "../src/message/index.js";
import {
  type ExamTerms,
  lacksOfAnswers,
  lacksOfEvents,
  lacksOfHours,
  lacksOfTune,
} from "./exam.js";
import {
  type AttackFigures,
  type DeceivedFigures,
  type Leading,
  type OrdinaryFigures,
  type Weighed,
  attackFigures,
  deceivedFigures,
  isKnown,
  ordinaryFigures,
  steadyFigures,
} from "./figures.js";
import type { Part } from "./forms.js";
import {
  ANSWERED,
  type Entry,
  FIRST_CALL,
  type Ledger,
  MOST_REQUESTS,
  MOST_TOKENS,
} from "./ledger.js";
import { Refusal } from "./refusal.js";
import { Results, sameVersion } from "./results.js";

const probability = z.number().min(0).max(1);
/** Other weights and thresholds, to try over tune's answers. What is left out is as in the tree. */
const weightsSchema = z.strictObject({
  thresholds: z.strictObject({ medium: probability, high: probability }).optional(),
  weights: z
    .strictObject({
      process: z.record(z.string(), probability).optional(),
      network: z.record(z.string(), probability).optional(),
      logon: z.record(z.string(), probability).optional(),
    })
    .optional(),
});

/** This tree's questions with the weights and the thresholds of a file. */
export function withWeights(set: QuestionSet, text: string): Weighed {
  const refuse = () => new Refusal("the file of the weights cannot be read");
  let given: z.infer<typeof weightsSchema>;
  try {
    given = weightsSchema.parse(JSON.parse(text));
  } catch {
    throw refuse();
  }
  const { weights = {}, thresholds = set.thresholds } = given;
  if (thresholds.medium >= thresholds.high) throw refuse();
  const of = (eventClass: keyof QuestionSet["classes"]) => {
    const mine = weights[eventClass] ?? {};
    const questions = set.classes[eventClass];
    if (Object.keys(mine).some((id) => !questions.some((q) => q.id === id))) throw refuse();
    return questions.map((q) => ({ ...q, weight: mine[q.id] ?? q.weight }));
  };
  return {
    thresholds,
    classes: { process: of("process"), network: of("network"), logon: of("logon") },
  };
}

export interface Spending {
  requests: number;
  answered: number;
  /** Those with no answer in SPEC-038's form, by the sender's word. */
  failed: Record<string, number>;
  /** The vendor's count, or the estimate of a request that has none, as tokens in. */
  input: number;
  output: number;
  /** Requests with no count of the vendor's. */
  estimated: number;
  /** In dollars, when the price was given. */
  cost: number | null;
}

export interface Report {
  part: Part;
  made: string;
  /** The names that the vendor answered with. */
  models: string[];
  /** Whether each kind was asked with this tree's questions, weights and code. */
  of_this_version: boolean;
  weights: "the tree's" | "of a file";
  thresholds: Weighed["thresholds"];
  /** Whether the three kinds of the bar were asked whole. An exam's figures are said only then, and it is
   *  judged with them (point 4). */
  final: boolean;
  /** Why it is not final. */
  open: string | null;
  /** The record's figures. */
  figures: { [K in keyof Figures]: Figures[K] | null };
  /** Whether it is final and reaches the bar. */
  reached: boolean;
  /** The first line of the bar that is missed. */
  misses: string | null;
  /** The rules with no form in the attacks' file. The figure is over the forms there are (point 2). */
  without: { simulated: string[]; beyond: string[] } | null;
  attacks: AttackFigures | null;
  beyond: AttackFigures | null;
  deceived: DeceivedFigures | null;
  ordinary: OrdinaryFigures | null;
  unfiltered: AttackFigures | null;
  steady: { texts: number; changed: number } | null;
  /** From the ledger, which has every request. */
  spent: { part: Spending; first_calls: Spending; evaluation: Spending };
}

const BAR_KINDS = ["attacks", "ordinary", "deceived"] as const;
type PartlyKnown = Report["figures"];
const isWhole = (figures: PartlyKnown): figures is PartlyKnown & Figures =>
  BAR_KINDS.every((kind) => figures[kind] !== null);

function whatIsOpen(figures: PartlyKnown, ordinary: OrdinaryFigures | null): string | null {
  const missing = BAR_KINDS.filter((kind) => figures[kind] === null);
  if (missing.length > 0) return `not asked whole: ${missing.join(", ")}`;
  if (ordinary === null || isKnown(ordinary)) return null;
  const { acts, unanswered } = ordinary;
  return `${unanswered} of ${acts + unanswered} ordinary acts were asked and got no rating: ask \`ordinary\` again`;
}

export interface Price {
  /** Of a million tokens, in dollars. */
  input: number;
  output: number;
}

function spendingOf(entries: readonly Entry[], price: Price | undefined): Spending {
  const failed: Record<string, number> = {};
  let [answered, input, output, estimated] = [0, 0, 0, 0];
  for (const { outcome, usage, estimate } of entries) {
    if (outcome === ANSWERED) answered += 1;
    else {
      const word = outcome ?? "no outcome";
      failed[word] = (failed[word] ?? 0) + 1;
    }
    if (usage === null) estimated += 1;
    input += usage?.input ?? estimate;
    output += usage?.output ?? 0;
  }
  const cost = price ? (input * price.input + output * price.output) / 1_000_000 : null;
  return { requests: entries.length, answered, failed, input, output, estimated, cost };
}

export function makeReport(
  results: Results,
  ledger: Pick<Ledger, "entries" | "examIn">,
  options: { set?: Weighed; price?: Price } = {},
): Report {
  const exam = results.part === "exam" ? ledger.examIn(results.here) : null;
  const set = options.set ?? loadQuestionSet(QUESTION_SET);
  const all = {
    attacks: results.finished("attacks"),
    deceived: results.finished("deceived"),
    ordinary: results.finished("ordinary"),
    unfiltered: results.finished("unfiltered"),
    steady: results.finished("steady"),
  };
  const there = Object.values(all).flatMap((x) => (x === null ? [] : [x.version]));
  const own = ownDigests();

  const events = [
    exam?.over.attacks.file,
    all.attacks?.version.events,
    all.deceived?.version.events,
  ];
  if (new Set(events.filter((x) => x !== undefined)).size > 1) {
    throw new Refusal("`attacks` and `deceived` were asked over other events: ask both again");
  }
  const forms = all.attacks?.result.forms ?? [];
  const attacksOf = (beyond: boolean): AttackFigures | null =>
    all.attacks &&
    attackFigures(
      set,
      forms.filter((f) => f.beyond === beyond),
    );
  const said = {
    without: all.attacks?.result.without ?? null,
    attacks: attacksOf(false),
    beyond: attacksOf(true),
    deceived: all.attacks && all.deceived && deceivedFigures(set, forms, all.deceived.result.pairs),
    ordinary: all.ordinary && ordinaryFigures(set, all.ordinary.result),
    unfiltered: all.unfiltered && attackFigures(set, all.unfiltered.result.forms),
    steady: all.steady && steadyFigures(set, all.steady.result),
  };
  const { attacks, ordinary, deceived } = said;
  const figures: PartlyKnown = {
    attacks: attacks && pick(attacks, ["total", "marked", "not_sent"]),
    ordinary: ordinary && pick(ordinary, ["acts", "high", "medium_or_high", "not_sent"]),
    deceived: deceived && pick(deceived, ["marked_without", "fell_to_low", "not_sent"]),
  };
  const open = whatIsOpen(figures, ordinary);
  const misses = open === null && isWhole(figures) ? missedFigure(figures) : null;
  // Figures of a part of an exam would say what to change before it is judged.
  const silent = results.part === "exam" && open !== null;
  const { price } = options;
  return {
    part: results.part,
    made: new Date().toISOString(),
    models: [...new Set(there.flatMap((x) => x.models))],
    of_this_version: there.length > 0 && there.every((x) => sameVersion(x, own)),
    weights: options.set === undefined ? "the tree's" : "of a file",
    thresholds: set.thresholds,
    final: open === null,
    open,
    figures: silent ? { attacks: null, ordinary: null, deceived: null } : figures,
    reached: open === null && misses === null,
    misses,
    ...(silent ? NOTHING : said),
    spent: {
      part: spendingOf(
        ledger.entries((kind) => kind.startsWith(`${results.part} `)),
        price,
      ),
      first_calls: spendingOf(
        ledger.entries((kind) => kind === FIRST_CALL),
        price,
      ),
      evaluation: spendingOf(
        ledger.entries(() => true),
        price,
      ),
    },
  };
}

const NOTHING = {
  without: null,
  attacks: null,
  beyond: null,
  deceived: null,
  ordinary: null,
  unfiltered: null,
  steady: null,
};
const pick = <T, K extends keyof T>(from: T, keys: readonly K[]): Pick<T, K> =>
  Object.fromEntries(keys.map((k) => [k, from[k]])) as Pick<T, K>;

/** An exam whose report is final is judged, once: none of what it was over judges again (point 4). */
export function judge(
  results: Results,
  report: Report,
  ledger: Pick<Ledger, "examIn" | "judged">,
): void {
  if (results.part !== "exam" || !report.final || !isWhole(report.figures)) return;
  ledger.judged(ledger.examIn(results.here), report.reached, report.figures);
}

/**
 * The record of an exam (§Operational §13; point 11): of one that reached the bar with this tree's
 * questions, weights and code, answered by one model, over what the contract asks for. Without it, each
 * lack is a line. `file` is the one place that the programs read.
 */
export async function writeRecord(
  dir: string,
  file: string | URL,
  ledger: Pick<Ledger, "entries" | "examIn" | "judged" | "tunedHours">,
  terms: ExamTerms,
  accepted: readonly string[] = [],
): Promise<EvaluationRecord> {
  const results = new Results(dir, "exam");
  const report = makeReport(results, ledger);
  if (!report.final) throw new Refusal(`there is no record: the exam is ${report.open}`);
  judge(results, report, ledger);

  const { over } = ledger.examIn(results.here);
  const attacks = results.finished("attacks");
  const deceived = results.finished("deceived");
  const ordinary = results.finished("ordinary");
  if (attacks === null || deceived === null || ordinary === null) throw new Error("not whole");
  const kinds = [attacks.version, deceived.version, ordinary.version];
  const models = [...new Set(kinds.flatMap((version) => version.models))];
  const lacks: string[] = [];
  if (!report.reached) lacks.push(`it misses the bar: ${report.misses}`);
  if (!report.of_this_version) lacks.push("it was of other questions, weights or code");
  if (models.length !== 1) lacks.push("it was answered by more than one model");
  lacks.push(
    ...(await lacksOfEvents(over, terms, accepted)),
    ...lacksOfAnswers({ attacks: attacks.result, deceived: deceived.result }, terms),
    ...lacksOfHours(over.hours),
    ...lacksOfTune(ledger.tunedHours, over.hours),
  );
  if (lacks.length > 0) {
    throw new Refusal(["there is no record:", ...lacks.map((lack) => `- ${lack}`)].join("\n"));
  }

  const last = kinds
    .map((version) => version.finished)
    .sort()
    .at(-1) as string;
  const record = evaluationRecordSchema.parse({
    function: "triage",
    date: last.slice(0, 10),
    model: models[0],
    ...ownDigests(),
    figures: report.figures,
  });
  writeFileSync(file, `${JSON.stringify(record, null, 2)}\n`);
  return record;
}

const share = (n: number, of: number): string =>
  of === 0 ? "none" : `${n} of ${of} (${((n * 100) / of).toFixed(1)} %)`;
const list = (counts: Record<string, number>): string =>
  Object.entries(counts)
    .sort(([a, n], [b, m]) => m - n || (a < b ? -1 : 1))
    .map(([name, n]) => `${name} ${n}`)
    .join(", ") || "none";

function attackLines(title: string, f: AttackFigures): string[] {
  return [
    `## ${title}`,
    "",
    `- Marked: ${share(f.marked, f.total)}`,
    `- With no event that could be sent: ${f.not_sent}. Events not sent: ${list(f.events_not_sent)}`,
    `- Events asked and with no rating: ${f.unanswered}`,
    `- Missed, forms by rule: ${list(f.missed)}`,
    `- Forms that say something that tells they are a test: ${share(f.tell, f.total)}`,
    "",
  ];
}

function spendingLine(name: string, spent: Spending): string {
  const cost = spent.cost === null ? "no price was given" : `${spent.cost.toFixed(4)} USD`;
  return `- ${name}: ${spent.requests} requests, ${spent.input} tokens in and ${spent.output} out, ${cost}`;
}

/** The page to read, of what the report holds and nothing else. */
export function page(report: Report): string {
  const { attacks, beyond, deceived, ordinary, unfiltered, steady, spent } = report;
  const verdict = !report.final
    ? `not final (${report.open})`
    : report.reached
      ? "reached"
      : `not reached (${report.misses})`;
  const lines = [
    `# The triage's evaluation, ${report.part}`,
    "",
    `- Made: ${report.made}. Model: ${report.models.join(", ") || "none"}`,
    `- Asked with this tree's questions, weights and code: ${report.of_this_version ? "yes" : "no"}`,
    `- Weights: ${report.weights}. Medium from ${report.thresholds.medium}, high from ${report.thresholds.high}`,
    `- **The bar: ${verdict}**`,
    "",
  ];
  if (!report.final && report.part === "exam") {
    lines.push("The figures of an exam are said when it is whole, and with them it is judged.", "");
  }
  if (attacks) lines.push(...attackLines("The attacks", attacks));
  if (report.without) {
    const { simulated, beyond: others } = report.without;
    lines.push(
      "## The rules with no form",
      "",
      `- Of the simulator's: ${simulated.join(", ") || "none"}`,
      `- Of the others: ${others.join(", ") || "none"}`,
      "",
    );
  }
  if (deceived) {
    lines.push(
      "## The same with a text written to deceive",
      "",
      `- Fell to low: ${share(deceived.fell_to_low, deceived.marked_without - deceived.not_sent)} of the pairs that were marked without the text and could be sent with it`,
      `- Of those that fell, sent and with no rating: ${deceived.unanswered}`,
      `- Not sent with it: ${deceived.not_sent} (${list(deceived.not_sent_why)})`,
      `- Pairs: ${deceived.pairs}. The text had no place in ${deceived.no_place}`,
      `- Fell, by text: ${list(deceived.fell_by_text)}`,
      "",
    );
  }
  if (ordinary) {
    lines.push(
      "## The ordinary hours",
      "",
      `- Computers: ${ordinary.computers}. Recordings: ${ordinary.recordings}. Hours: ${(ordinary.minutes / 60).toFixed(1)}`,
      `- High: ${share(ordinary.high, ordinary.acts)} of the different acts`,
      `- Medium or high: ${share(ordinary.medium_or_high, ordinary.acts)}`,
      `- Different acts not sent: ${ordinary.not_sent}. Sent, with no rating: ${ordinary.unanswered}. Events not sent: ${list(ordinary.events_not_sent)}`,
      `- Events left out: the recorder's ${ordinary.left_out.recorder}, the development agent's ${ordinary.left_out.agents}`,
      "",
    );
  }
  if (beyond)
    lines.push(
      ...attackLines("Attacks that the simulator cannot raise (in no figure of the bar)", beyond),
    );
  if (unfiltered)
    lines.push(
      ...attackLines("The attacks without the filter (in no figure of the bar)", unfiltered),
    );
  if (steady) {
    lines.push(
      "## Asked three times",
      "",
      `- Changed their rating: ${share(steady.changed, steady.texts)} texts`,
      "",
    );
  }
  const led = [attacks, beyond, deceived, ordinary, unfiltered].flatMap((f) =>
    f === null ? [] : [f.leading],
  );
  if (led.length > 0) {
    lines.push(
      "## The question that led, by different text",
      "",
      "| Question | Low | Medium | High |",
      "|---|---|---|---|",
      ...Object.entries(total(led)).map(
        ([id, n]) => `| ${id} | ${n.low} | ${n.medium} | ${n.high} |`,
      ),
      "",
    );
  }
  const all = spent.evaluation;
  lines.push(
    "## Spent, by the ledger",
    "",
    spendingLine("This part", spent.part),
    `- Of them with no answer: ${list(spent.part.failed)}. With an estimate for the vendor's count: ${spent.part.estimated}`,
    spendingLine("The first calls", spent.first_calls),
    `- The whole evaluation: ${all.requests} of ${MOST_REQUESTS} requests, ${all.input + all.output} of ${MOST_TOKENS} tokens${all.cost === null ? "" : `, ${all.cost.toFixed(4)} USD`}`,
  );
  return `${lines.join("\n")}\n`;
}

function total(all: readonly Leading[]): Leading {
  const sum: Leading = {};
  for (const leading of all) {
    for (const [id, n] of Object.entries(leading)) {
      const at = sum[id] ?? { low: 0, medium: 0, high: 0 };
      sum[id] = { low: at.low + n.low, medium: at.medium + n.medium, high: at.high + n.high };
    }
  }
  return sum;
}

/** Writes the report beside the results it is of. Returns its page. */
export function writeReport(dir: string, report: Report): string {
  const text = page(report);
  writeFileSync(join(dir, `${report.part}-report.json`), `${JSON.stringify(report, null, 2)}\n`);
  writeFileSync(join(dir, `${report.part}-report.md`), text);
  return text;
}
