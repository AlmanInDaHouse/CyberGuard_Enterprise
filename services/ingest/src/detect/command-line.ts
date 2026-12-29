// SPEC-040 §Data contracts §1: the folded command line, which a rule's `CommandLine` values are
// compared with, and what such a value may hold. A PURE module (no dependency on engine.ts).
//
// Windows' programs accept one command written in many ways, so the line is brought to one form
// before a rule reads it, and a rule writes that form alone. The folded text lives while its
// event is evaluated: it is not stored, sent or logged.

/** Step 1: the quotes, the backtick, the caret and SPEC-021's seven curly quotes, as code units. */
const REMOVED: ReadonlySet<number> = new Set([
  0x22, 0x27, 0x60, 0x5e, 0x2018, 0x2019, 0x201a, 0x201b, 0x201c, 0x201d, 0x201e,
]);

/** Step 3: the en dash, the em dash and the horizontal bar, which PowerShell takes for `-`. */
const DASHES: ReadonlySet<number> = new Set([0x2013, 0x2014, 0x2015]);

const SPACE = 0x20;
const HYPHEN = 0x2d;
const SLASH = 0x2f;

/**
 * Step 2: Unicode's White_Space, and the controls U+0000 to U+001F. Written out, since
 * JavaScript's `\s` lacks U+0085 and has U+FEFF, which is not White_Space.
 */
function isBlank(unit: number): boolean {
  if (unit <= SPACE) return true;
  if (unit < 0x85) return false;
  return (
    unit === 0x85 ||
    unit === 0xa0 ||
    unit === 0x1680 ||
    (unit >= 0x2000 && unit <= 0x200a) ||
    unit === 0x2028 ||
    unit === 0x2029 ||
    unit === 0x202f ||
    unit === 0x205f ||
    unit === 0x3000
  );
}

/**
 * The line as a rule reads it, or null when nothing but blanks is left of it, which a rule reads
 * as a line not known (§3). One pass over its UTF-16 units: every character a step names is one
 * unit, so a surrogate, paired or alone, passes as it is. Each blank waits until a character
 * follows it, which makes a run of them, across a removed quote too, one space, and leaves one
 * space at each end (steps 2 and 4). The case is lowered last, on the whole text: `toLowerCase`
 * can lengthen it, and makes none of the characters of the steps before it.
 */
export function foldCommandLine(line: string): string | null {
  const units = new Uint16Array(line.length + 2);
  let length = 0;
  let afterBlank = true;
  for (let i = 0; i < line.length; i += 1) {
    const unit = line.charCodeAt(i);
    if (REMOVED.has(unit)) continue;
    if (isBlank(unit)) {
      afterBlank = true;
      continue;
    }
    if (afterBlank) {
      units[length] = SPACE;
      length += 1;
    }
    units[length] = DASHES.has(unit) || (afterBlank && unit === SLASH) ? HYPHEN : unit;
    length += 1;
    afterBlank = false;
  }
  if (length === 0) return null;
  units[length] = SPACE;
  length += 1;
  return Buffer.from(units.buffer, 0, length * 2)
    .toString("utf16le")
    .toLowerCase();
}

// A rule set looks for some hundreds of values in each line, nearly all of them absent, and to
// scan a line of 4096 units for each costs more than the cycle can take (§Operational §2). So a
// line keeps which runs of three units it holds, as the bits of a set, and a value one of whose
// runs is not among them is not looked for. Two runs can share a bit: a value whose bits are all
// there is still looked for in the text, which alone decides.

/** The bits of a line's set, a power of two: 4 KiB for each line. */
const GRAM_BITS = 15;
const GRAM_MASK = 2 ** GRAM_BITS - 1;

/** The bit of the run that ends at `unit`, from the bit of the one before: five bits for each unit. */
const nextGram = (gram: number, unit: number): number => ((gram << 5) ^ unit) & GRAM_MASK;

/** The bit of each run of three units of `text`. */
function* gramsOf(text: string): Generator<number> {
  let gram = 0;
  for (let i = 0; i < text.length; i += 1) {
    gram = nextGram(gram, text.charCodeAt(i));
    if (i >= 2) yield gram;
  }
}

/** A value of a rule's CommandLine, lowercased, with the bits a line that holds it has. */
export class LineValue {
  private readonly grams: readonly number[];

  constructor(readonly text: string) {
    this.grams = [...new Set(gramsOf(text))];
  }

  /** Whether `bits`, a line's, has every bit of the value. */
  mayBeIn(bits: Uint32Array): boolean {
    for (const gram of this.grams) {
      if (((bits[gram >>> 5] as number) & (1 << (gram & 31))) === 0) return false;
    }
    return true;
  }
}

/** A folded line, and the runs of three units it holds. */
export class FoldedLine {
  private readonly bits = new Uint32Array(2 ** GRAM_BITS / 32);

  constructor(readonly text: string) {
    let gram = 0;
    for (let i = 0; i < text.length; i += 1) {
      gram = nextGram(gram, text.charCodeAt(i));
      if (i >= 2) this.bits[gram >>> 5] = (this.bits[gram >>> 5] as number) | (1 << (gram & 31));
    }
  }

  /** The folded line of `line`, or null when it is absent. */
  static of(line: string): FoldedLine | null {
    const text = foldCommandLine(line);
    return text === null ? null : new FoldedLine(text);
  }

  holds(value: LineValue): boolean {
    return value.mayBeIn(this.bits) && this.text.includes(value.text);
  }
}

/** The fewest characters of a value that are not spaces; with no more, it is a whole word (§1). */
const MIN_CHARACTERS = 2;

/**
 * Why a `CommandLine` value is refused (§1, §3), or null: it could never be found in a folded
 * line, or not as it is written, or it is too short, or it names the agent's own mark. The other
 * checks of a string value (no wildcard, not empty, no `\\`) are the loader's.
 */
export function commandLineValueRefusal(value: string): string | null {
  for (let i = 0; i < value.length; i += 1) {
    const unit = value.charCodeAt(i);
    if (REMOVED.has(unit)) {
      return "holds a quote, a backtick or a caret, which are removed from the line before it is read";
    }
    if (DASHES.has(unit)) {
      return 'holds a dash other than "-", which is read as "-"';
    }
    if (unit !== SPACE && isBlank(unit)) {
      return "holds a blank other than a space, which is read as one space";
    }
    if (unit === SPACE && value.charCodeAt(i + 1) === SPACE) {
      return "holds two spaces in a row, which are read as one";
    }
    if (unit === SLASH && (i === 0 || value.charCodeAt(i - 1) === SPACE)) {
      return 'holds a "/" at its start or after a space, which is read as "-"';
    }
  }
  const characters = [...value.replaceAll(" ", "")].length;
  if (characters < MIN_CHARACTERS) {
    return `has fewer than ${MIN_CHARACTERS} characters that are not spaces`;
  }
  if (characters === MIN_CHARACTERS && !(value.startsWith(" ") && value.endsWith(" "))) {
    return `has ${MIN_CHARACTERS} characters that are not spaces, and not a space at each end`;
  }
  if (value.toLowerCase().includes("redacted")) {
    return 'holds "redacted", which the agent writes in place of a secret and anybody can type';
  }
  return null;
}
