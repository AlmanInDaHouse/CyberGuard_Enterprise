import { describe, expect, test } from "vitest";
import { foldCommandLine } from "../src/detect/command-line.js";
import { evaluateRule, parseRule } from "../src/detect/engine.js";
import { evt, rawRule } from "./helpers/eval.js";

// cmdrule_ac_001 — SPEC-040 §Data contracts §1: each step of the folding and their order, with a
// line that needs all of them; blanks at both ends; a `/` inside an address stays; an empty line,
// one of blanks and one of quotes alone read as absent. Characters outside ASCII are built from
// their numbers.

const chr = (...codes: number[]): string => String.fromCodePoint(...codes);

/** SPEC-021's curly quotes: U+2018 to U+201B, U+201C to U+201E. */
const CURLY = [0x2018, 0x2019, 0x201a, 0x201b, 0x201c, 0x201d, 0x201e];
const DASHES = [0x2013, 0x2014, 0x2015];

/** Unicode 16's White_Space, whole. */
const WHITE_SPACE = [
  0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x20, 0x85, 0xa0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004,
  0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000,
];
const CONTROLS = Array.from({ length: 0x20 }, (_, i) => i);

describe("cmdrule_ac_001 — each step", () => {
  test("cmdrule_ac_001: the quotes, the backtick, the caret and the seven curly quotes are removed, inside a word too", () => {
    for (const code of [0x22, 0x27, 0x60, 0x5e, ...CURLY]) {
      const c = chr(code);
      const name = `U+${code.toString(16)}`;
      expect(foldCommandLine(`${c}tool${c} al${c}pha`), name).toBe(" tool alpha ");
    }
  });

  test("cmdrule_ac_001: every run of blanks and controls becomes one space", () => {
    for (const code of [...WHITE_SPACE, ...CONTROLS]) {
      const c = chr(code);
      const name = `U+${code.toString(16)}`;
      expect(foldCommandLine(`tool${c}alpha`), name).toBe(" tool alpha ");
      expect(foldCommandLine(`tool${c} ${c}${c}alpha`), name).toBe(" tool alpha ");
    }
  });

  test("cmdrule_ac_001: what Unicode does not call White_Space is no blank", () => {
    // The zero-width no-break space, which JavaScript's `\s` takes, and three more without width.
    for (const code of [0xfeff, 0x200b, 0x180e, 0x2060]) {
      const c = chr(code);
      expect(foldCommandLine(`tool${c}alpha`), `U+${code.toString(16)}`).toBe(` tool${c}alpha `);
    }
    // The blanks of the test above are the engine's own White_Space, none missing.
    const engine: number[] = [];
    for (let code = 0; code <= 0xffff; code += 1) {
      if (/\p{White_Space}/u.test(String.fromCharCode(code))) engine.push(code);
    }
    expect(engine).toEqual(WHITE_SPACE);
  });

  test("cmdrule_ac_001: the en dash, the em dash and the horizontal bar become a hyphen", () => {
    for (const code of DASHES) {
      const c = chr(code);
      const name = `U+${code.toString(16)}`;
      expect(foldCommandLine(`tool ${c}alpha be${c}ta`), name).toBe(" tool -alpha be-ta ");
    }
  });

  test("cmdrule_ac_001: one space stands before the text and one after it, whatever its ends are", () => {
    expect(foldCommandLine("tool")).toBe(" tool ");
    expect(foldCommandLine("  tool \t ")).toBe(" tool ");
    expect(foldCommandLine(`"  tool  "`)).toBe(" tool ");
  });

  test("cmdrule_ac_001: a / that follows a space becomes a hyphen, and stays anywhere else", () => {
    expect(foldCommandLine("tool /alpha")).toBe(" tool -alpha ");
    expect(foldCommandLine("/alpha tool")).toBe(" -alpha tool ");
    expect(foldCommandLine("tool https://files.example/a/b /alpha:c/d")).toBe(
      " tool https://files.example/a/b -alpha:c/d ",
    );
    // Only the one that follows the space.
    expect(foldCommandLine("tool //alpha / /")).toBe(" tool -/alpha - - ");
  });

  test("cmdrule_ac_001: the text is lowercased, also where that lengthens it", () => {
    expect(foldCommandLine("TOOL -Alpha")).toBe(" tool -alpha ");
    // A capital I with a dot becomes two units: what follows it is not lost.
    expect(foldCommandLine(`TOOL ${chr(0x130)} /ALPHA`)).toBe(` tool i${chr(0x307)} -alpha `);
    // The Kelvin sign is a k.
    expect(foldCommandLine(`TOO${chr(0x212a)} ALPHA`)).toBe(" took alpha ");
  });

  test("cmdrule_ac_001: a pair of surrogates and a lone one pass as they are", () => {
    const pair = chr(0x1f600);
    expect(foldCommandLine(`tool ${pair} /alpha`)).toBe(` tool ${pair} -alpha `);
    const lone = String.fromCharCode(0xd83d);
    expect(foldCommandLine(`tool ${lone}/alpha ${lone} beta`)).toBe(
      ` tool ${lone}/alpha ${lone} beta `,
    );
    // A pair whose case changes.
    expect(foldCommandLine(`tool ${chr(0x10400)}`)).toBe(` tool ${chr(0x10428)} `);
  });
});

describe("cmdrule_ac_001 — the order", () => {
  test("cmdrule_ac_001: a line that needs every step reads as its plain form", () => {
    const line = [
      ` \t"TO^OL"`,
      `"" 'x86`, // The blanks at both sides of an emptied quote are one run.
      `"`,
      chr(0xa0, 0x3000),
      `"${chr(0x2014)}AL\`PHA"`,
      `${chr(0x201c)}/BE^TA${chr(0x201d)}`,
      "https://files.example/A",
      chr(0x85),
    ].join(" ");
    expect(foldCommandLine(line)).toBe(" tool x86 -alpha -beta https://files.example/a ");
  });

  test("cmdrule_ac_001: a removed quote does not hide the space before a /, nor make one", () => {
    expect(foldCommandLine(`tool "/alpha"`)).toBe(" tool -alpha ");
    expect(foldCommandLine(`tool"/alpha"`)).toBe(" tool/alpha ");
  });

  test("cmdrule_ac_001: a folded line is a fixed point of the folding", () => {
    for (const line of [`"TOOL"  /alpha`, `a ${chr(0x2013)}b`, "//x", ` ${chr(0x130)}`]) {
      const once = foldCommandLine(line);
      expect(once).not.toBeNull();
      expect(foldCommandLine(once as string)).toBe(once);
    }
  });

  test("cmdrule_ac_001: no character of the plane folds to one that the steps take away", () => {
    // Lowering the case comes last: it must make no quote, blank, dash or slash of its own.
    const taken = new Set([
      0x22,
      0x27,
      0x60,
      0x5e,
      ...CURLY,
      ...DASHES,
      ...WHITE_SPACE,
      ...CONTROLS,
    ]);
    taken.delete(0x20);
    const wrong: string[] = [];
    for (let code = 0; code <= 0xffff; code += 1) {
      const folded = foldCommandLine(`x${String.fromCharCode(code)}x`) ?? "";
      const units = [...folded].map((c) => c.codePointAt(0) as number);
      if (units.some((u) => taken.has(u)) || folded.includes("  ")) wrong.push(code.toString(16));
    }
    expect(wrong).toEqual([]);
  });
});

describe("cmdrule_ac_001 — an absent line", () => {
  const BLANK_LINES = ["", " ", " \t\r\n ", chr(0xa0, 0x2003, 0x85), `""`, ` "' ^ `, chr(...CURLY)];

  test("cmdrule_ac_001: an empty line, one of blanks and one of quotes alone read as absent", () => {
    for (const line of BLANK_LINES) {
      expect(foldCommandLine(line), JSON.stringify(line)).toBeNull();
    }
  });

  test("cmdrule_ac_001: a rule reads the folded line, and nothing of an absent one", () => {
    const rule = parseRule(
      rawRule({ line: { "CommandLine|contains": " -add " }, condition: "line" }),
    );
    const matches = (commandLine: string | null) =>
      evaluateRule(rule, evt({ commandLine })) !== null;
    // The three forms §1 names.
    expect(matches("net user bob x /ADD")).toBe(true);
    expect(matches(`net  user bob x "/add"`)).toBe(true);
    expect(matches("n^et user bob x /a^dd")).toBe(true);
    // A longer word is another word, and an address holds no switch.
    expect(matches("net user bob x /address")).toBe(false);
    expect(matches("tool https://files.example/add")).toBe(false);
    for (const line of [...BLANK_LINES, null]) {
      expect(matches(line), JSON.stringify(line)).toBe(false);
    }
  });

  test("cmdrule_ac_001: the event keeps its line as it arrived", () => {
    const rule = parseRule(
      rawRule({ line: { "CommandLine|contains": " -add " }, condition: "line" }),
    );
    const line = `TOOL  "/ADD"`;
    const match = evaluateRule(rule, evt({ commandLine: line }));
    expect(match).not.toBeNull();
    const source = match?.sourceEvent;
    expect(source?.classUid === 1007 ? source.commandLine : undefined).toBe(line);
  });
});
