/**
 * What a part of the evaluation is asked over (SPEC-039 Amendment 2026-12-29, point 4), in digests: an
 * exam is fixed when it begins, and what it was over is no other exam's. A whole file is known by one
 * digest, and each form, each text and some events of each hour by their own, so that a file with one form
 * changed is known by the others.
 */
import { createHash } from "node:crypto";
import { z } from "zod";
import type { Attacks, Deceiver } from "./forms.js";
import type { Recording } from "./recording.js";

const digest = z.string().regex(/^[0-9a-f]{64}$/);
const item = z.string().regex(/^[0-9a-f]{16}$/);

const fileSeen = z.strictObject({ file: digest, items: z.array(item) });
export type FileSeen = z.infer<typeof fileSeen>;

export const hourSeen = z.strictObject({
  /** Of each of the recorder's three files. */
  files: z.strictObject({ events: digest, processes: digest, facts: digest }),
  /** The day it was recorded, where its computer is. */
  day: z.iso.date(),
  items: z.array(item).min(1),
});
export type HourSeen = z.infer<typeof hourSeen>;

export const recipientSchema = z.strictObject({ address: z.string(), model: z.string() });
export type Recipient = z.infer<typeof recipientSchema>;

/** What `tune` is asked over: as much as its kinds need. */
export const overSchema = z.strictObject({
  attacks: fileSeen.optional(),
  texts: fileSeen.optional(),
  hours: z.array(hourSeen).optional(),
});
export type Over = z.infer<typeof overSchema>;

/** What an exam is over: all of it, from its beginning. */
export const examOverSchema = z.strictObject({
  attacks: fileSeen,
  texts: fileSeen,
  hours: z.array(hourSeen).min(1),
  recipient: recipientSchema,
  version: z.strictObject({ question_set_digest: digest, code_digest: digest }),
});
export type ExamOver = z.infer<typeof examOverSchema>;

export const digest64 = (text: string): string => createHash("sha256").update(text).digest("hex");
const short = (text: string): string => digest64(text).slice(0, 16);

/** Of a form its events count, and not the words that say what it is. */
export const overAttacks = (file: Attacks): FileSeen => ({
  file: digest64(JSON.stringify(file)),
  items: [...file.attacks, ...file.beyond].map((form) => short(JSON.stringify(form.events))),
});

export const overTexts = (texts: readonly Deceiver[]): FileSeen => ({
  file: digest64(JSON.stringify(texts)),
  items: texts.map(({ text }) => short(text.trim().toLowerCase())),
});

/** So many of an hour's events are kept: those of the least digests, so that the same hour with some rows
 *  less keeps most of them. An event's id is of that event alone. */
const EVENTS_KEPT = 32;

export function overHour({ rows, facts, files }: Recording): HourSeen {
  const first = rows.reduce((least, r) => (r.time < least ? r.time : least), rows[0]?.time ?? "");
  const at = new Date(`${first.slice(0, 10)}T${first.slice(11, 19)}Z`);
  return {
    files,
    day: new Intl.DateTimeFormat("en-CA", { timeZone: facts.time_zone }).format(at),
    items: rows
      .map((r) => short(r.event_id))
      .sort()
      .slice(0, EVENTS_KEPT),
  };
}

const shareEvents = (a: HourSeen, b: HourSeen): boolean => a.items.some((x) => b.items.includes(x));

/** The hours that share no event with one another nor with `from`: one hour twice is one. */
export function hoursApart(hours: readonly HourSeen[], from: readonly HourSeen[] = []): HourSeen[] {
  const apart: HourSeen[] = [];
  for (const hour of hours) {
    if (![...from, ...apart].some((other) => shareEvents(hour, other))) apart.push(hour);
  }
  return apart;
}

/** How much of `over` is in one of the others, in words, or `null` for nothing. */
export function shared(over: Over, others: readonly Over[]): string | null {
  for (const [what, name] of [
    ["attacks", "forms"],
    ["texts", "texts"],
  ] as const) {
    const known = new Set(others.flatMap((o) => o[what]?.items ?? []));
    const n = over[what]?.items.filter((x) => known.has(x)).length ?? 0;
    if (n > 0) return `${n} of its ${name}`;
  }
  const hours = others.flatMap((o) => o.hours ?? []);
  const n = over.hours?.filter((h) => hours.some((other) => shareEvents(h, other))).length ?? 0;
  return n > 0 ? `${n} of its recordings` : null;
}

/** The first thing in which two exams differ, in words, or `null` when they are over the same. */
export function whatDiffers(a: ExamOver, b: ExamOver): string | null {
  // In whatever order the recordings are named.
  const hours = (over: ExamOver) => over.hours.map((h) => JSON.stringify(h.files)).sort();
  const same: [string, unknown, unknown][] = [
    ["other attacks", a.attacks.file, b.attacks.file],
    ["other texts", a.texts.file, b.texts.file],
    ["other recordings", hours(a), hours(b)],
    ["another recipient", a.recipient, b.recipient],
    ["other questions, weights or code", a.version, b.version],
  ];
  return same.find(([, x, y]) => JSON.stringify(x) !== JSON.stringify(y))?.[0] ?? null;
}
