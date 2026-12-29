// SPEC-041 cmdview_ac_011: command lines whose author wants a page to take them for something else.
// They are data: no test runs one. Each is written in parts, and a number is the code point of a
// character that the page shows as its code, so this file is ASCII and says by itself what the page
// shows, without the page's own rule.

type Part = string | number;

export interface HostileLine {
  name: string;
  /** The line as the api gives it. */
  line: string;
  /** The same, with each number of its parts as `U+XXXX`. */
  shown: string;
  /** Those codes, in their order. */
  codes: string[];
}

const code = (point: number) => `U+${point.toString(16).toUpperCase().padStart(4, "0")}`;

function hostile(name: string, ...parts: Part[]): HostileLine {
  return {
    name,
    line: parts.map((p) => (typeof p === "number" ? String.fromCodePoint(p) : p)).join(""),
    shown: parts.map((p) => (typeof p === "number" ? code(p) : p)).join(""),
    codes: parts.filter((p) => typeof p === "number").map(code),
  };
}

/** Letters that a browser would lay out from right to left. */
const HEBREW = String.fromCodePoint(0x5d0, 0x5d1, 0x5d2, 0x5d3);

/** Characters that a reader sees, near those that he does not: a letter with its accent apart, a dot
 *  pattern of Braille, a Hangul letter and an ideograph. They stay as they are. */
const SEEN = String.fromCodePoint(0x65, 0x301, 0x2801, 0x1100, 0x4e2d);

export const HOSTILE_LINES: readonly HostileLine[] = [
  hostile(
    "markup",
    'tool.exe <img src=x onerror="window.ran=1"> <a href="https://files.example.test/">open</a>',
    " <script>window.ran=1</script> <b class='cg-refusal'>bold</b> <!-- <button>Hide</button>",
  ),
  hostile(
    "an address",
    "viewer.exe https://files.example.test/a?b=1#c javascript:window.ran=1 mailto:a@example.test",
  ),
  hostile("entities", "tool.exe &lt;b&gt;x&lt;/b&gt; &#8238; &amp;nbsp; {{7*7}} ${7*7}"),
  hostile("runs of spaces", 'tool.exe   "a  b"    c   '),
  hostile(
    "bidirectional characters",
    "open report",
    0x202e,
    "fdp.exe",
    0x202a,
    "a",
    0x202b,
    "b",
    0x202d,
    "c",
    0x202c,
    0x2066,
    "d",
    0x2067,
    "e",
    0x2068,
    "f",
    0x2069,
    0x200e,
    0x200f,
    0x61c,
    " end",
  ),
  hostile("letters from right to left", `tool.exe ${HEBREW} --safe ${HEBREW} 123`),
  hostile(
    "control characters",
    "tool.exe",
    0x0,
    "a",
    0x7,
    0x8,
    "b",
    0x9,
    "c",
    0xa,
    "second line",
    0xd,
    0xa,
    "third",
    0x1b,
    "[31mred",
    0x7f,
    0x85,
    0x9b,
    "end",
  ),
  hostile(
    "invisible characters",
    "to",
    0x200b,
    "ol",
    0x200c,
    ".e",
    0x200d,
    "xe",
    0x2060,
    " --",
    0xad,
    "flag",
    0xfeff,
    0x2063,
    0xe0041,
    0xe007f,
    "end",
  ),
  hostile(
    "odd blanks",
    "tool.exe",
    0xa0,
    "a",
    0x1680,
    "b",
    0x2003,
    "c",
    0x2028,
    "d",
    0x2029,
    "e",
    0x202f,
    "f",
    0x205f,
    "g",
    0x3000,
    "h i",
  ),
  hostile(
    // Letters and marks by their category, that a font shows as nothing or as a blank.
    "invisible characters of other categories",
    "to",
    0x34f,
    "ol",
    0x115f,
    0x1160,
    ".e",
    0x17b4,
    0x17b5,
    "xe",
    0x180b,
    " --",
    0x3164,
    "flag",
    0xfe0f,
    0xffa0,
    0xe0100,
    "end",
  ),
  hostile("the blank Braille pattern", "tool.exe", 0x2800, "--a", 0x2800, 0x2800, "b"),
  hostile("letters with accents and symbols", `tool.exe ${SEEN} --a`),
  hostile(
    "characters of no meaning",
    "tool.exe ",
    0xe000,
    "a",
    0xffff,
    "b",
    0x10ffff,
    "c",
    0xd800,
    "d",
  ),
  hostile("1024 units with no blank", "a1/".repeat(341), "z"),
];

/** Something a person typed: the agent hid nothing in it. */
export const TYPED_MARK = "tool.exe --note <redacted> --end";
