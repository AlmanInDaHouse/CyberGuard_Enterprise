import { z } from "zod";
import { sendFailureCode } from "./errors.js";
import type { NotifyEmail } from "./index.js";

// SPEC-039 §Operational §9 / SPEC-014 and ADR-0017, Amendments 2026-12-27 — the five emails about the
// AI, which no incident causes: fixed texts, by email alone, through the same bounded send as
// ./index.ts's. The AI's reader writes the notices, and it sees the events: what is not a kind, a
// month, an amount, a currency or a day of the form below makes the notice unreadable, so no word
// of an event, of the vendor or of whoever took that process reaches an email.

/** A notice as `ai.notices` holds it. */
export interface NoticeRow {
  kind: string;
  function: string;
  /** Its time in UTC, `YYYY-MM-DD HH:MM`, from the database. */
  at: string;
  numbers: unknown;
}

/** The functions of the AI, as the product names them. */
const FUNCTION_NAMES = new Map([["triage", "AI triage"]]);

const Spending = z.object({
  month: z.string().regex(/^\d{4}-(?:0[1-9]|1[0-2])$/),
  amount: z.coerce.string().regex(/^\d{1,10}(?:\.\d{1,2})?$/),
  currency: z.enum(["EUR", "USD"]),
});
const Deletion = z.object({ deletion_day: z.iso.date() });

interface NoticeText {
  subject: string;
  /** What happened, in one line, before the function and the time. */
  opening: string;
  /** More lines of the block that the function and the time begin. */
  facts?: string[];
  closing: string;
}

/** What the last two say of the day. */
const deletionFacts = (numbers: unknown): string[] => [
  `Deletion: ${Deletion.parse(numbers).deletion_day} (UTC)`,
];
const KEEPING =
  "Putting the key back and starting the server again before that day keeps it. What reaches the end of its own period sooner is deleted at that end.";

/** Each kind's text. One whose numbers are not of its form throws. */
const TEXTS = new Map<string, (name: string, numbers: unknown) => NoticeText>([
  [
    "amount_passed",
    (name, numbers) => {
      const { month, amount, currency } = Spending.parse(numbers);
      return {
        subject: `${name}: the month's spending passed the amount set`,
        opening: `The ${name}'s spending of the month has passed the amount that an admin set.`,
        facts: [`Month:    ${month} (UTC)`, `Amount:   ${amount} ${currency}`],
        closing: "Nothing has stopped. The dashboard's page AI shows the spending.",
      };
    },
  ],
  [
    "key_refused",
    (name) => ({
      subject: `${name}: the key is refused, or the account has no credit`,
      opening: `The vendor of the ${name} refuses its key, or the vendor's account has no credit.`,
      closing:
        "The triage tries again each hour. New events wait for their mark for a day at most. Detection, the alerts and their notices go on.",
    }),
  ],
  [
    "model_changed",
    (name) => ({
      subject: `${name}: the model has changed`,
      opening: `The daily check found that the model of the ${name} has changed: it answers with another name, or rates the check's invented events in another way.`,
      closing:
        "The triage goes on. Its marks change no alert and close nothing. The dashboard's page AI says since when.",
    }),
  ],
  [
    "key_removed",
    (name, numbers) => ({
      subject: `${name}: the key was removed`,
      opening: `The server started with no key of the ${name}. What the triage kept will be deleted.`,
      facts: deletionFacts(numbers),
      closing: KEEPING,
    }),
  ],
  [
    "deletion_near",
    (name, numbers) => ({
      subject: `${name}: what was kept is about to be deleted`,
      opening: `The key of the ${name} is still missing, and what the triage kept will be deleted.`,
      facts: deletionFacts(numbers),
      closing: KEEPING,
    }),
  ],
]);

/** The email of a notice, or null for one that is not of a form above. */
export function aiNoticeText(notice: NoticeRow): { subject: string; text: string } | null {
  const name = FUNCTION_NAMES.get(notice.function);
  const textOf = TEXTS.get(notice.kind);
  if (name === undefined || textOf === undefined) return null;
  let content: NoticeText;
  try {
    content = textOf(name, notice.numbers);
  } catch {
    return null;
  }
  return {
    subject: `[CyberGuard] ${content.subject}`,
    text: [
      content.opening,
      "",
      `Function: ${name}`,
      `Time:     ${notice.at} UTC`,
      ...(content.facts ?? []),
      "",
      content.closing,
    ].join("\n"),
  };
}

/**
 * Sends one of the five by email, once, within `limitMs`. It NEVER throws (ADR-0017 §2): null when
 * the relay took it, else the failure's code, never its message, which can quote the recipient. The
 * caller logs it, since it tries again.
 */
export async function sendAiNotice(
  email: NotifyEmail,
  message: { subject: string; text: string },
  limitMs: number,
): Promise<string | null> {
  try {
    await email.mailer.sendMail({ from: email.from, to: email.recipient, ...message }, limitMs);
    return null;
  } catch (err) {
    return sendFailureCode(err);
  }
}
