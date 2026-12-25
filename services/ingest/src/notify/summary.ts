// SPEC-036 Amendment 2026-12-25 §4 / ADR-0017 Amendment 2026-12-25 — the daily summary of silent
// computers: an email tied to no incident, beside ./index.ts's, through the same bounded send. The
// webhook does not carry it: its receiver is often a third party's, and the summary holds the
// computers' names, which no other notification does.

import { sendFailureCode } from "./errors.js";
import { NOTIFY_SEND_LIMIT_MS, type NotifyConfig } from "./index.js";

/** The summary's three parts, in their order. */
export const SUMMARY_PARTS = ["silent", "announced", "unheard"] as const;
export type SummaryPart = (typeof SUMMARY_PARTS)[number];

export interface SummaryLine {
  agentId: string;
  /** The computer's name as its agent sent it: any text, which `printable` cleans. */
  hostname: string | null;
  /** When it was last heard: ISO 8601, in UTC. */
  since: string;
  /** What it said then. */
  leaving: "stop" | "shutdown" | "suspend" | null;
}

export interface SummarySection {
  part: SummaryPart;
  lines: SummaryLine[];
  /** The silences that belong to `lines` and did not fit there. */
  more: number;
  /** Those an earlier summary listed, which go on. */
  older: number;
}

export interface SilenceSummary {
  orgId: string;
  /** The day it is of, YYYY-MM-DD. */
  day: string;
  sections: SummarySection[];
}

const HEADINGS: Record<SummaryPart, string> = {
  silent: "Silent for an hour or more without a goodbye, and not always on:",
  announced: "Always on, shut down or asleep for an hour or more:",
  unheard: "Not heard from for 7 days or more:",
};

const SAID = {
  stop: "said its service was told to stop",
  shutdown: "said it was shutting down",
  suspend: "said it was going to sleep",
};

/** The longest name a line shows, in code points. */
const NAME_MAX = 64;
const REPLACEMENT = String.fromCodePoint(0xfffd);
/**
 * What a name may not put in the email: a control, a character that changes the direction of the
 * text or has no width, one unassigned or half a surrogate pair, and every line break or space but
 * the ordinary one.
 */
const UNPRINTABLE = /[\p{C}\p{Default_Ignorable_Code_Point}]|(?! )\p{Z}/gu;

/** What makes a mail program show a name as a web or a mail address, which no computer's name has. */
const ADDRESS = /[/\\:@]/g;

/**
 * The name an agent gave its computer, cut, with one mark for each character not printable, and
 * with nothing that reads as a link: whoever controls an endpoint writes it, and an analyst reads it.
 */
function printable(name: string | null): string {
  const shown = [...(name ?? "")].slice(0, NAME_MAX).join("").replace(UNPRINTABLE, REPLACEMENT);
  if (shown.trim() === "") return "(no name)";
  return shown.replace(ADDRESS, REPLACEMENT).replaceAll(".", "[.]");
}

function lineText(line: SummaryLine): string {
  const since = `${line.since.slice(0, 16).replace("T", " ")} UTC`;
  const said = line.leaving === null ? "said nothing" : SAID[line.leaving];
  return `- ${printable(line.hostname)}, agent ${line.agentId}, since ${since}, ${said}`;
}

function sectionText(section: SummarySection): string[] {
  return [
    "",
    HEADINGS[section.part],
    ...section.lines.map(lineText),
    ...(section.more > 0 ? [`Not listed here, for the next summary: ${section.more}`] : []),
    ...(section.older > 0
      ? [`Listed in an earlier summary and still going on: ${section.older}`]
      : []),
  ];
}

/**
 * Send an org's summary by email, once, under the carrier's limit, and say whether the relay took it.
 * As `notifyIncidentCreated` it NEVER throws (ADR-0017 §2): a failure is logged with its code and the
 * org, never its message, which can quote the recipient. False, too, when no email is configured.
 */
export async function notifySilenceSummary(
  notify: NotifyConfig,
  summary: SilenceSummary,
): Promise<boolean> {
  const { email } = notify;
  if (email === undefined) return false;
  try {
    // The subject holds no name: only the text does.
    const subject = `[CyberGuard] Daily summary of silent computers, ${summary.day}`;
    const text = [
      "Computers whose agent is not reporting. Each silence is listed once in each part.",
      "",
      `Org: ${summary.orgId}`,
      ...summary.sections.flatMap(sectionText),
    ].join("\n");
    await email.mailer.sendMail(
      { from: email.from, to: email.recipient, subject, text },
      notify.sendLimitMs ?? NOTIFY_SEND_LIMIT_MS,
    );
    return true;
  } catch (err) {
    notify.log.warn(
      { channel: "email", code: sendFailureCode(err), org_id: summary.orgId },
      "silence summary send failed",
    );
    return false;
  }
}
