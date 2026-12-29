/**
 * Where a text stands at one point: which programs' and commands' words may pass there (SPEC-038
 * §Data contracts §1). The reader keeps one as it reads and the writer another as it writes, since
 * what became a placeholder gives no place. The checker has a reading of its own of the same rules.
 */
import { WORDS } from "../words/index.js";
import { PARAMS, TOOLS } from "./words.js";

/** Switches after which a command begins. */
export const RUNS_NEXT: ReadonlySet<string> = new Set([
  "/c",
  "/k",
  "/r",
  "-c",
  "-co",
  "-com",
  "-comm",
  "-comma",
  "-comman",
  "-command",
  "-commandwithargs",
]);
const SWITCHES: ReadonlySet<string> = new Set(["switch", "letter", "operator", "takes", "param"]);
/** The switches whose capitals may say another thing; PowerShell's parameters and operators have no case. */
const CASED: ReadonlySet<string> = new Set(["switch", "letter", "takes"]);
const head = (kind: string): string => kind.split(" ", 1)[0] as string;
export const isSwitch = (kind: string): boolean => SWITCHES.has(head(kind));
export const isCased = (kind: string): boolean => CASED.has(head(kind));
/** What does not part two numbers: an ending, a drive, a root. */
export const NO_WORD: ReadonlySet<string> = new Set([
  "extension",
  "prefix",
  "drive",
  "environment",
]);

/** A program's name, in lower case and without its ending. */
export const stemOf = (name: string): string =>
  name.toLowerCase().replace(/\.(?:exe|com|cmd|msc)$/, "");
/** The tool that a program reads as. */
export const toolOf = (stem: string): string =>
  Object.hasOwn(WORDS.sameAfter, stem) ? (WORDS.sameAfter[stem] as string) : stem;

export class Place {
  /** A command may begin here. */
  command = true;
  /** After a `=`. */
  assigned = false;
  /** After `powershell`, before its first command. */
  fresh = false;
  /** After a word of a program, or a `:`. */
  follows = false;
  /** After a value: where PowerShell's operators stand. */
  operand = false;
  /** After a switch: where none does. */
  switched = false;
  hosts = new Set<string>();
  /** The last three programs that have words of their own. */
  tools: string[] = [];
  /** The last two commands of PowerShell. */
  cmdlets: string[] = [];
  /** One-letter switches side by side. */
  run: { last: string; fell: boolean } | null = null;
  /** A number, and no word of the list since. */
  number = false;
  /** After `cmd`, before its switch that says that a command follows. */
  private cmdsRun = false;

  constructor(given: readonly string[] = []) {
    for (const g of given) this.program(g);
  }

  copy(): Place {
    return Object.assign(new Place(), this, {
      hosts: new Set(this.hosts),
      tools: [...this.tools],
      cmdlets: [...this.cmdlets],
      run: this.run === null ? null : { ...this.run },
    });
  }

  program(stem: string): void {
    const name = toolOf(stem);
    if (WORDS.hosts.includes(name)) {
      this.hosts.add(name);
      if (name === "powershell") this.fresh = true;
      else this.cmdsRun = true;
    } else if (TOOLS.has(name))
      this.tools = [...this.tools.filter((x) => x !== name), name].slice(-3);
  }

  named(): string[] {
    return [...this.hosts, ...this.tools];
  }

  has(tool: string): boolean {
    return this.hosts.has(tool) || this.tools.includes(tool);
  }

  /** Whether `/c`, `/k` or `/r` is cmd's own here: the first after its name. It is no letter to spell with. */
  isCmdsRun(low: string): boolean {
    return this.cmdsRun && /^\/[ckr]$/.test(low);
  }

  word(kind: string, listed: string): void {
    const low = listed.toLowerCase();
    if (this.isCmdsRun(low)) this.cmdsRun = false;
    // By the word and not by the kind it was found under: the checker sees the word alone.
    const program =
      Object.hasOwn(WORDS.files, listed) ||
      Object.hasOwn(WORDS.bare, listed) ||
      (Object.hasOwn(WORDS.command, listed) && this.command);
    if (program) {
      const cmdlet = Object.hasOwn(WORDS.alias, low)
        ? (WORDS.alias[low] as string)
        : PARAMS.has(listed)
          ? listed
          : undefined;
      if (cmdlet !== undefined && (this.command || this.assigned || this.fresh)) {
        this.cmdlets = [...this.cmdlets.filter((x) => x !== cmdlet), cmdlet].slice(-2);
        this.fresh = false;
      }
      this.program(stemOf(low));
    }
    this.follows = program || kind.startsWith("after ");
    this.command = (kind === "switch" || kind === "letter") && RUNS_NEXT.has(low);
    this.assigned = false;
    this.operand = !isSwitch(kind);
    // `-split` is certutil's switch too, and the checker sees the word alone.
    this.switched = !this.operand && (kind !== "operator" || Object.hasOwn(WORDS.switch, listed));
    if (kind !== "letter") this.run = null;
    if (!NO_WORD.has(kind)) this.number = false;
  }

  sign(c: string): void {
    this.run = null;
    if (c === '"' || c === "'") return;
    if (/[|&;({]/.test(c)) this.command = true;
    else if (c !== "@") this.command = false;
    if (c !== "@") this.assigned = c === "=";
    if (/[|&;]/.test(c)) this.fresh = false;
    this.follows = c === ":";
    this.operand = /[)\]}*]/.test(c);
    this.switched = false;
  }

  redirect(): void {
    this.run = null;
    this.command = false;
    this.assigned = false;
    this.follows = false;
    this.operand = false;
    this.switched = false;
  }

  hole(piece: string): void {
    this.run = null;
    this.command = piece === "<newline>";
    if (this.command) this.fresh = false;
    this.assigned = false;
    this.follows = false;
    this.operand = piece !== "<newline>" && piece !== "<switch>";
    this.switched = piece === "<switch>";
  }

  digits(): void {
    this.hole("");
    this.number = true;
  }

  /** Whether a word that depends on what came before may stand here. */
  allows(kind: string, listed: string): boolean {
    if (kind === "command") return this.command;
    if (kind === "operator") {
      if (!this.hosts.has("powershell")) return false;
      if (/^-b?not$/.test(listed)) return !this.operand && !this.switched;
      return this.operand || (!this.switched && /^-(?:join|split)$/.test(listed));
    }
    if (kind === "param")
      return this.cmdlets.some((c) => PARAMS.get(c)?.get(listed.toLowerCase()) === listed);
    if (kind.startsWith("takes ")) return this.has(kind.slice(6));
    if (kind.startsWith("after ")) {
      const tool = kind.slice(6);
      if (!this.has(tool) || !(this.follows || !WORDS.inOrder.includes(tool))) return false;
      // An entry that begins by a parameter stands where the parameter does.
      const parameter = /^-\w+(?=[ :])/.exec(listed)?.[0].toLowerCase();
      return (
        parameter === undefined || this.cmdlets.some((c) => PARAMS.get(c)?.has(parameter) === true)
      );
    }
    return true;
  }
}
