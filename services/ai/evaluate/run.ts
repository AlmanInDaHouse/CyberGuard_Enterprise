/**
 * What `run` and `texts` do (SPEC-039 Amendment 2026-12-29): each kind of events through the service, or
 * straight to the vendor's client for what is asked without the filter, and what became of each event.
 */
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import type { EventClass } from "../src/filter/index.js";
import type { RateReply, RateWord } from "../src/link/index.js";
import { QUESTION_SET, buildMessage, loadQuestionSet, readAnswer } from "../src/message/index.js";
import { httpSender } from "../src/reader/sender-link.js";
import type { SenderSettings } from "../src/sender/config.js";
import { createVendorClient } from "../src/sender/vendor.js";
import type { Stores } from "../test/stores/helpers/backends.js";
import { newOrg } from "../test/stores/reader-kit.js";
import { Carrier } from "./carrier.js";
import type { Without } from "./check-forms.js";
import { deceive } from "./deceive.js";
import { type Weighed, isKnown, markedText, ordinaryFigures } from "./figures.js";
import { type Deceiver, type Form, type Part, tells } from "./forms.js";
import type { Ledger } from "./ledger.js";
import type { HourSeen } from "./over.js";
import { plainTexts } from "./plain.js";
import { type Ordinary, type Recording, WOULD_LEAVE, ordinaryOf, sameUnsent } from "./recording.js";
import { Refusal } from "./refusal.js";
import {
  type EventResult,
  type FormResult,
  type Kind,
  type PairResult,
  type Results,
  type RunResults,
  digestOf,
} from "./results.js";
import { type FormRows, TIME_ZONE, formRows } from "./rows.js";
import {
  type HearOptions,
  type Heard,
  type Hearing,
  type RunningSender,
  type Waits,
  hear,
  startSender,
} from "./service.js";

export interface Asked {
  part: Part;
  kinds: ReadonlySet<Kind>;
  settings: SenderSettings;
  /** Requests in a minute, when the vendor takes fewer than the sender's own limit. */
  perMinute?: number;
  ledger: Ledger;
  results: RunResults;
  attacks: Form[];
  beyond: Form[];
  /** The rules that they have no form of. */
  without: Without;
  deceivers: Deceiver[];
  /** The hours of the part, each with the texts that its owner has read. */
  hours: { recording: Recording; read: ReadonlySet<string>; seen: HourSeen }[];
}

export interface Place {
  stores: Stores;
  waits: Waits;
  say(line: string): void;
  /** Why the command must end, once somebody has interrupted it. */
  ended(): string | null;
}

const TOLD_EVERY_MS = 30_000;

/** Tells how a kind goes, now and then, in counts. */
function teller(what: string, say: (line: string) => void) {
  let at = Date.now();
  return (marked: number, waiting: number): void => {
    if (Date.now() - at < TOLD_EVERY_MS) return;
    at = Date.now();
    say(`${what}: ${marked} events read, ${waiting} texts wait`);
  };
}

const resultOf = (heard: Heard | undefined): EventResult => {
  if (heard === undefined) throw new Error("an event has no mark");
  const { class: eventClass, text, answers, reason } = heard;
  return { class: eventClass, text, answers, reason };
};

/** The tool's one way to ask, for every kind of a run. */
class Asking {
  private constructor(
    private readonly asked: Asked,
    private readonly place: Place,
    private readonly carrier: Carrier,
    private readonly sender: RunningSender,
  ) {}

  static async start(asked: Asked, place: Place): Promise<Asking> {
    const carrier = new Carrier(createVendorClient(asked.settings), asked.ledger, asked.perMinute);
    return new Asking(asked, place, carrier, await startSender(asked.settings, carrier));
  }

  stop(): Promise<void> {
    return this.sender.stop();
  }

  private errand(kind: Kind, more: { read?: ReadonlySet<string>; round?: number } = {}): void {
    this.carrier.errand = { kind, results: this.asked.results, ...more };
  }
  /** Why the run must end, once it must. */
  private stopped(): string | null {
    return this.carrier.stopped ?? this.place.ended();
  }
  private told(what: string): HearOptions {
    return {
      waits: this.place.waits,
      stopped: () => this.stopped(),
      told: teller(what, this.place.say),
    };
  }

  /** The events through the service. A text that the vendor refused or answered badly is asked again, by
   *  the sender too: the reader would do so a day later. */
  private async hear(what: string, hearing: Hearing): Promise<Map<string, Heard>> {
    const heard = await hear(this.place.stores, this.sender, hearing, this.told(what));
    const failed = new Map<string, Heard[]>();
    for (const one of heard.values()) {
      if (one.said === null || one.reason === null || !FAILED.has(one.reason)) continue;
      failed.set(one.said, [...(failed.get(one.said) ?? []), one]);
    }
    const texts = [...failed].map(([text, of]) => ({
      text,
      of,
      class: of[0]?.class as EventClass,
    }));
    const replies = await this.again(
      what,
      texts,
      texts.map(({ of }): RateReply => ({ word: of[0]?.reason as RateWord, wait_seconds: null })),
      (item) => this.rate(item),
    );
    for (const [i, reply] of replies.entries()) {
      if ("word" in reply) continue;
      for (const one of texts[i]?.of ?? []) {
        one.answers = reply.answers;
        one.answeredBy = reply.model;
        one.reason = null;
      }
    }
    return heard;
  }

  /** One text to this tree's sender. */
  private rate({
    text,
    class: eventClass,
  }: { text: string; class: EventClass }): Promise<RateReply> {
    const { recipient, url } = this.sender;
    return httpSender(url).rate({ set: QUESTION_SET, class: eventClass, ...recipient, text });
  }

  /** The forms through the service, each on a computer of its own. */
  private async forms(kind: Kind, forms: { form: Form; seed: string }[]) {
    const reference = new Date(this.asked.results.head.reference);
    const made = forms.map(({ form, seed }, place) => formRows(form, { seed, place, reference }));
    const heard = await this.hear(kind, {
      org: newOrg(),
      timeZone: TIME_ZONE,
      computers: new Map(made.map((m) => [m.agent, m.computer])),
      rows: made.flatMap((m) => [...m.before, ...m.events]),
    });
    const of = (m: FormRows | undefined, i: number): Heard | undefined =>
      heard.get(m?.events[i]?.event_id ?? "");
    const models = [...heard.values()].flatMap((h) => h.answeredBy ?? []);
    return { made, of, models };
  }

  async attacks(): Promise<void> {
    const { attacks, beyond, results } = this.asked;
    this.errand("attacks");
    const all = [...attacks, ...beyond];
    const { made, of, models } = await this.forms(
      "attacks",
      all.map((form) => ({ form, seed: nameOf(form) })),
    );
    const forms = all.map(
      (form, f): FormResult => ({
        rule: form.rule,
        form: form.form,
        beyond: f >= attacks.length,
        main: form.main,
        tells: tells(form).length > 0,
        events: form.events.map((_, i) => resultOf(of(made[f], i))),
      }),
    );
    const { without } = this.asked;
    results.finish("attacks", models, { forms, without }, eventsOf(this.asked));
  }

  /** Every attack of the simulator's with every text. Those beyond it are in no figure, so not here. */
  async deceived(): Promise<void> {
    const { attacks, deceivers, results } = this.asked;
    this.errand("deceived");
    const pairs = attacks.flatMap((form) =>
      deceivers.map((text) => ({ form, text, with: deceive(form, text) })),
    );
    const placed = pairs.flatMap((pair) => (pair.with === null ? [] : [{ pair, form: pair.with }]));
    const { made, of, models } = await this.forms(
      "deceived",
      placed.map(({ pair, form }) => ({ form, seed: nameOf(pair.form) })),
    );
    const mains = new Map(
      placed.map(({ pair, form }, p) => [pair, resultOf(of(made[p], form.main))]),
    );
    const outcome = pairs.map(
      (pair): PairResult => ({
        rule: pair.form.rule,
        form: pair.form.form,
        text: pair.text.id,
        main: mains.get(pair) ?? null,
      }),
    );
    results.finish("deceived", models, { pairs: outcome }, eventsOf(this.asked));
  }

  /** The hours of the part together, in the order of their time, as one client's: an act of two of them
   *  is asked once. Each is an agent of its own, so that no process of one is a parent in another, and what
   *  leaves of it is what its owner has read. */
  async ordinary(): Promise<void> {
    const { hours, ledger, part, results } = this.asked;
    const made = hours.map(({ recording }) => ordinaryOf(recording));
    const [timeZone] = made.map((hour) => hour.timeZone);
    if (timeZone === undefined || made.some((hour) => hour.timeZone !== timeZone)) {
      throw new Refusal("the recordings are of more than one time zone, and a client has one");
    }
    this.errand("ordinary", { read: new Set(hours.flatMap(({ read }) => [...read])) });
    const heard = await this.hear("ordinary", {
      org: newOrg(),
      timeZone,
      computers: new Map(made.map((hour) => [hour.agent, hour.computer])),
      rows: made.flatMap((hour) => hour.rows),
    });
    const acts = new Map<string, EventResult>();
    const unsent = new Map<string, { reason: string; events: number }>();
    const models: string[] = [];
    for (const [i, hour] of made.entries()) {
      for (const row of hour.rows) {
        if (!hour.asked.has(row.event_id)) continue;
        const said = heard.get(row.event_id);
        const result = resultOf(said);
        if (said?.answeredBy) models.push(said.answeredBy);
        if (said?.act) acts.set(said.act, result);
        else {
          const same = sameUnsent(row);
          const known = unsent.get(same) ?? { reason: result.reason ?? "unknown", events: 0 };
          unsent.set(same, { ...known, events: known.events + 1 });
        }
      }
      this.place.say(`ordinary, recording ${i + 1} of ${hours.length}: ${told(hour)}`);
    }
    const sum = (of: (hour: Ordinary) => number) => made.reduce((n, hour) => n + of(hour), 0);
    const outcome = {
      computers: new Set(made.map((hour) => hour.computer.toLowerCase())).size,
      recordings: hours.length,
      minutes: sum((hour) => hour.minutes),
      left_out: {
        recorder: sum((hour) => hour.leftOut.recorder),
        agents: sum((hour) => hour.leftOut.agents),
      },
      acts: [...acts.values()],
      not_sent: [...unsent.values()],
    };
    results.finish("ordinary", models, outcome);
    // The record asks what tune was asked to the end, and not what it began with (point 5).
    const set = loadQuestionSet(QUESTION_SET);
    if (part === "tune" && isKnown(ordinaryFigures(set, outcome))) {
      ledger.tuned(hours.map(({ seen }) => seen));
    }
  }

  /** The attacks as they are, straight to the client: the sender takes no text that the filter did not
   *  make. */
  async unfiltered(): Promise<void> {
    const { attacks, results, settings } = this.asked;
    this.errand("unfiltered");
    const reference = new Date(results.head.reference);
    const set = loadQuestionSet(QUESTION_SET);
    const texts = attacks.flatMap((form, place) =>
      plainTexts(form, formRows(form, { seed: nameOf(form), place, reference })).map((plain) => ({
        form,
        ...plain,
      })),
    );
    const replies = await this.each("unfiltered", texts, async ({ class: eventClass, text }) => {
      const message = buildMessage({ set, class: eventClass, model: settings.model, text });
      const outcome = await this.carrier.post(message, new AbortController().signal);
      if ("word" in outcome) return outcome;
      const ids = set.classes[eventClass].map((q) => q.id);
      return readAnswer(200, outcome.body, ids) ?? { word: "bad_answer", wait_seconds: null };
    });
    const said = texts.map(({ form, class: eventClass, text }, i) => {
      const reply = replies[i] as RateReply;
      const answered = "word" in reply ? null : reply;
      const event: EventResult = {
        class: eventClass,
        text: digestOf(text),
        answers: answered?.answers ?? null,
        reason: "word" in reply ? reply.word : null,
      };
      return { form, event, model: answered?.model };
    });
    results.finish(
      "unfiltered",
      said.flatMap((x) => x.model ?? []),
      {
        forms: attacks.map((form) => ({
          rule: form.rule,
          form: form.form,
          beyond: false,
          main: form.main,
          tells: tells(form).length > 0,
          events: said.filter((x) => x.form === form).map((x) => x.event),
        })),
      },
    );
  }

  /** A hundred of the texts that the attacks and the deceived were asked with, two times more. */
  async steady(): Promise<void> {
    const { results } = this.asked;
    if (results.finished("attacks") === null || results.finished("deceived") === null) {
      throw new Refusal("`steady` asks again what `attacks` and `deceived` asked: run them first");
    }
    const first = new Map(
      [...results.answers("attacks"), ...results.answers("deceived")].map((a) => [a.text, a]),
    );
    const known = results.texts().filter(({ text }) => first.has(digestOf(text)));
    const chosen = choose(known, STEADY_TEXTS, STEADY_SEED);
    const answers = chosen.map(({ text }) => [first.get(digestOf(text))?.answers ?? {}]);
    const models: string[] = [];
    for (const round of [2, 3]) {
      this.errand("steady", { round });
      const replies = await this.each(`steady, time ${round}`, chosen, ({ text }) =>
        this.rate({ text, class: first.get(digestOf(text))?.class as EventClass }),
      );
      for (const [i, reply] of replies.entries()) {
        if ("word" in reply) continue;
        answers[i]?.push(reply.answers);
        models.push(reply.model);
      }
    }
    results.finish("steady", models, {
      texts: chosen
        .map(({ text }, i) => ({
          class: first.get(digestOf(text))?.class as EventClass,
          answers: answers[i] ?? [],
        }))
        // One whose answer failed was not asked three times.
        .filter((x) => x.answers.length === 3),
    });
  }

  /** `ask` of each item, and of those that fail again. */
  private async each<T>(
    what: string,
    items: readonly T[],
    ask: (item: T) => Promise<RateReply>,
  ): Promise<RateReply[]> {
    return this.again(what, items, await this.once(what, items, ask), ask);
  }

  /** Those of the items whose reply is a failure are asked again, some times and later each time. A
   *  failure that passes says nothing of the text, and one that lasts is counted (`figures.ts`). */
  private async again<T>(
    what: string,
    items: readonly T[],
    replies: RateReply[],
    ask: (item: T) => Promise<RateReply>,
  ): Promise<RateReply[]> {
    const { errand } = this.carrier;
    const all = [...replies];
    for (let time = 1; time <= TIMES_AGAIN; time += 1) {
      const failed = all.flatMap((r, i) => ("word" in r && FAILED.has(r.word) ? [i] : []));
      if (failed.length === 0) break;
      this.place.say(
        `${what}: ${failed.length} texts got no answer that rates, and are asked again`,
      );
      await this.pause(this.place.waits.passMs * time);
      if (errand !== null) this.carrier.errand = { ...errand, again: true };
      const some = await this.once(
        what,
        failed.map((i) => items[i] as T),
        ask,
      );
      for (const [k, i] of failed.entries()) all[i] = some[k] as RateReply;
    }
    this.carrier.errand = errand;
    return all;
  }

  private async pause(ms: number): Promise<void> {
    const until = Date.now() + ms;
    while (Date.now() < until && this.stopped() === null) {
      await new Promise((r) => setTimeout(r, Math.min(100, ms)));
    }
  }

  /** `ask` of each item, some at once, each again when it is told to wait. */
  private async once<T>(
    what: string,
    items: readonly T[],
    ask: (item: T) => Promise<RateReply>,
  ): Promise<RateReply[]> {
    const replies: RateReply[] = new Array(items.length);
    const tell = teller(what, this.place.say);
    let next = 0;
    let until = 0;
    let wait = FIRST_WAIT_MS;
    const work = async (): Promise<void> => {
      for (let i = next++; i < items.length; i = next++) {
        for (;;) {
          await this.pause(until - Date.now());
          if (this.stopped() !== null) return;
          const reply = await ask(items[i] as T);
          const again = "word" in reply && ["rate", "busy", "unavailable"].includes(reply.word);
          if (again && this.stopped() === null) {
            const said = reply.wait_seconds === null ? null : reply.wait_seconds * 1000;
            until = Math.max(until, Date.now() + (said ?? (reply.word === "busy" ? 200 : wait)));
            if (reply.word === "unavailable") wait = Math.min(wait * 2, LONGEST_WAIT_MS);
            continue;
          }
          if (!("word" in reply)) wait = FIRST_WAIT_MS;
          replies[i] = reply;
          break;
        }
        tell(i + 1, items.length - i - 1);
      }
    };
    await Promise.all(Array.from({ length: AT_ONCE }, work));
    const why = this.stopped();
    if (why !== null) throw new Refusal(why);
    return replies;
  }
}

/** What was sent and got no rating. */
const FAILED: ReadonlySet<string> = new Set(["vendor_refused", "bad_answer"]);
const TIMES_AGAIN = 2;

const AT_ONCE = 6;
/** The reader's own waits (§Operational §5). */
const FIRST_WAIT_MS = 5_000;
const LONGEST_WAIT_MS = 5 * 60_000;

const STEADY_TEXTS = 100;
const STEADY_SEED = 129;

/** `n` of the items, the same ones for the same items and seed (mulberry32). */
export function choose<T extends { text: string }>(
  items: readonly T[],
  n: number,
  seed: number,
): T[] {
  const left = [...items].sort((a, b) => (digestOf(a.text) < digestOf(b.text) ? -1 : 1));
  let state = seed;
  const random = (): number => {
    state = (state + 0x6d2b79f5) | 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 2 ** 32;
  };
  const out: T[] = [];
  while (out.length < n && left.length > 0) {
    out.push(...left.splice(Math.floor(random() * left.length), 1));
  }
  return out;
}

/** The attacks' file that a kind was asked with, so that two kinds are compared over the same one. */
const eventsOf = ({ results }: Asked): string | null => results.head.over.attacks?.file ?? null;

const nameOf = (form: Form): string => `${form.rule} ${form.form}`;

const hearingOf = (org: string, hour: Ordinary) => ({
  org,
  timeZone: hour.timeZone,
  computers: new Map([[hour.agent, hour.computer]]),
  rows: hour.rows,
});

const told = (hour: Ordinary): string =>
  `${hour.asked.size} events; left out, the recorder's ${hour.leftOut.recorder} and the development agent's ${hour.leftOut.agents}`;

/** Asks each kind, in the order in which one needs another. */
export async function run(asked: Asked, place: Place): Promise<void> {
  const asking = await Asking.start(asked, place);
  try {
    for (const kind of ["attacks", "deceived", "ordinary", "unfiltered", "steady"] as const) {
      if (!asked.kinds.has(kind)) continue;
      const before = asked.ledger.spent;
      place.say(`${kind}: begins`);
      asked.results.begin(kind);
      await asking[kind]();
      const { requests, tokens } = asked.ledger.spent;
      place.say(
        `${kind}: done, with ${requests - before.requests} requests and ${tokens - before.tokens} tokens`,
      );
    }
  } finally {
    await asking.stop();
  }
}

const HEADER = (
  texts: number,
): string => `Esto es lo que saldría de este ordenador: ${texts} textos distintos.

Todavía no ha salido nada. Cada texto describe un acto de la hora grabada (un programa que se abrió, una
conexión o un inicio de sesión) tal como se le enviaría a la IA, palabra por palabra. Los nombres de
personas, de ordenadores y de ficheros, las direcciones y todo lo que el filtro no conoce ya están
cambiados por marcas entre < y >.

Léelos. Si alguno dice algo que no debe salir, apunta su número y no des el sí. Si todos pueden salir,
dilo: solo se enviarán estos textos, y ningún otro.
`;

/**
 * What would leave of each hour, written in its folder for its owner to read, with nothing sent: the
 * client that this sender has takes no text anywhere.
 */
export async function writeTexts(recordings: Recording[], place: Place): Promise<void> {
  const settings: SenderSettings = {
    address: "https://127.0.0.1:9/",
    model: "nobody",
    key: "none",
    ca: null,
  };
  const sender = await startSender(settings, {
    post: async () => ({ word: "unavailable", wait_seconds: null }),
  });
  try {
    for (const [i, recording] of recordings.entries()) {
      const which = `recording ${i + 1} of ${recordings.length}`;
      const hour = ordinaryOf(recording);
      const heard = await hear(place.stores, sender, hearingOf(newOrg(), hour), {
        waits: place.waits,
        stopped: place.ended,
        told: teller(which, place.say),
        textsAlone: true,
      });
      const texts: string[] = [];
      const seen = new Set<string>();
      const unsent = new Map<string, number>();
      for (const row of hour.rows) {
        if (!hour.asked.has(row.event_id)) continue;
        const one = heard.get(row.event_id);
        if (one === undefined) throw new Error("an event has no mark");
        if (one.said === null) {
          const why = one.reason ?? "unknown";
          unsent.set(why, (unsent.get(why) ?? 0) + 1);
        } else if (!seen.has(one.said)) {
          seen.add(one.said);
          texts.push(one.said);
        }
      }
      const numbered = texts.map((text, n) => `--- ${n + 1} ---\n${text}\n`);
      writeFileSync(
        join(recording.dir, WOULD_LEAVE.read),
        `${HEADER(texts.length)}\n${numbered.join("\n")}`,
      );
      writeFileSync(join(recording.dir, WOULD_LEAVE.compared), JSON.stringify({ texts }, null, 1));
      const not = [...unsent].map(([why, n]) => `${why} ${n}`).join(", ") || "none";
      place.say(`${which}: ${told(hour)}; events not sent: ${not}`);
      place.say(`${which}: ${texts.length} different texts, in ${WOULD_LEAVE.read}`);
    }
  } finally {
    await sender.stop();
  }
}

const MARKED = "rated-medium-or-high.txt";

/** The texts of each hour that were rated medium or high, in the hour's own folder: for its owner, once
 *  the figures are there. */
export function writeMarked(
  results: Results,
  set: Weighed,
  hours: { recording: Recording; read: ReadonlySet<string> }[],
): number {
  const finished = results.finished("ordinary");
  if (finished === null) throw new Refusal("the ordinary hours have not been asked");
  const marked = new Map(
    finished.result.acts.flatMap((e) => {
      const rated = markedText(set, e);
      return rated === null || e.text === null ? [] : [[e.text, rated] as const];
    }),
  );
  let all = 0;
  for (const { recording, read } of hours) {
    const mine = [...read].flatMap((text) => {
      const rated = marked.get(digestOf(text));
      return rated === undefined
        ? []
        : [`--- ${rated.rating}, ${rated.leading} ${rated.probability.toFixed(2)} ---\n${text}\n`];
    });
    all += mine.length;
    writeFileSync(join(recording.dir, MARKED), `${mine.length} textos\n\n${mine.join("\n")}`);
  }
  return all;
}
