// SPEC-040 §Data contracts §5 — the minimums of the fixture of a rule that reads the command line,
// apart from the test that runs the rules' fixtures, so that they are tested themselves
// (cmdrule-ac-008-fixture-minimums.test.ts). A gap names what is missing, never a line.

/** A single-event case of a fixture, as rules-ac-002 parses one. */
export interface LineCase {
  name: string;
  event: Record<string, unknown>;
  expected_match: boolean;
}

const value = (c: LineCase, key: string): unknown => c.event[key] ?? null;
const lineOf = (c: LineCase): string | null => {
  const line = value(c, "CommandLine");
  return typeof line === "string" ? line : null;
};

/** How many keys differ between two cases, an absent one counting as null. */
function differences(a: LineCase, b: LineCase): number {
  const keys = new Set([...Object.keys(a.event), ...Object.keys(b.event)]);
  return [...keys].filter((key) => value(a, key) !== value(b, key)).length;
}

/** The file name of a case's program, lowercased. */
function programOf(c: LineCase): string {
  const image = String(value(c, "Image"));
  return image.slice(image.lastIndexOf("\\") + 1).toLowerCase();
}

// The three kinds of trick of §1, each by what a line holds past its program, whose own quotes are
// how a path is ordinarily written: a run of blanks, or a blank that is no space; a character that
// the folding removes; and a dash other than `-`, or a `/` that starts a word, quoted or not.
const PROGRAM = /^\s*"[^"]*"/;
const CURLY_QUOTES = String.fromCharCode(0x2018, 0x2019, 0x201a, 0x201b, 0x201c, 0x201d, 0x201e);
const LONG_DASHES = String.fromCharCode(0x2013, 0x2014, 0x2015);
const TRICKS: readonly RegExp[] = [
  /\s\s|[^\S ]/,
  new RegExp(`["'^\`${CURLY_QUOTES}]`),
  new RegExp(`\\s["'^\`${CURLY_QUOTES}]*/|[${LONG_DASHES}]`),
];

function holdsEveryTrick(line: string): boolean {
  const rest = line.replace(PROGRAM, "");
  return TRICKS.every((trick) => trick.test(rest));
}

/** What §5 asks of the fixture of a rule that reads the line and `cases` do not hold. */
export function lineFixtureGaps(cases: readonly LineCase[]): string[] {
  const positives = cases.filter((c) => c.expected_match);
  const negatives = cases.filter((c) => !c.expected_match);
  const withLine = negatives.filter((c) => lineOf(c) !== null);
  const programs = new Set(positives.map(programOf));
  const nearMisses = withLine.filter((n) => positives.some((p) => differences(n, p) === 1));
  const ordinary = withLine.filter((n) => programs.has(programOf(n)));

  const gaps: string[] = [];
  if (positives.length < 3) gaps.push("three positive cases");
  if (negatives.length < 4) gaps.push("four negative cases");
  if (!positives.some((c) => holdsEveryTrick(lineOf(c) ?? ""))) {
    gaps.push(
      "a positive case whose line holds the three tricks: extra blanks, a quote or a caret, and another dash or slash",
    );
  }
  // What the agent hides of such a line, as the line arrives (SPEC-021 §Data contracts §1).
  if (!positives.some((c) => (lineOf(c) ?? "").includes("<redacted>"))) {
    gaps.push("a positive case whose line holds <redacted>, as the agent hides a secret in it");
  }
  if (!negatives.some((c) => c.event.CommandLine === null)) {
    gaps.push("a negative case with CommandLine: null");
  }
  if (!nearMisses.some((near) => ordinary.some((use) => use !== near))) {
    gaps.push(
      "two negative cases with a line: a near miss, one key away from a positive, and an ordinary use of a positive's program",
    );
  }
  return gaps;
}
