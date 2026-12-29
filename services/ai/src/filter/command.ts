/**
 * The command that is read, among those of a line: its programs, and what it says of what follows them
 * (SPEC-038 §Requirements F5). All that a command says is its own and ends with it, and `ends.ts` says where.
 */
import { toolOf } from "./place.js";
import { namesSecret } from "./programs.js";

/** Commands and members that take a name and then its value, each an argument of its own. */
const NAME_THEN_VALUE: ReadonlySet<string> = new Set(
  `setx set-itemproperty sp new-itemproperty set-variable sv new-variable nv setenvironmentvariable setvalue
  setrequestheader add`.split(/\s+/),
);
/** Programs that run another, whose name and arguments follow their own. */
const LAUNCHERS: ReadonlySet<string> = new Set(
  "start call psexec psexec64 paexec runas pcalua conhost".split(" "),
);
/** A name that stands apart from its value, after `reg`'s switch for one and after PowerShell's, cut short or not. */
const NAMED = /(?:\\{0,3}["']([^"'&|;<>\n]+)|([^\s"'&|;<>,]+))/.source;
const OF_REG = new RegExp(`(?:^|[\\s"'(,;{])[-/]v[\\s:=]+${NAMED}`, "gi");
const OF_POWERSHELL = new RegExp(
  `(?:^|[\\s"'(,;{])(?:-n(?:a(?:me?)?)?[\\s:]+|env:[\\\\/]?)${NAMED}`,
  "gi",
);
/** The registry's keys whose every value Windows runs, behind a hive or the key that holds them. */
const RUN_KEY =
  /\b(?:HK(?:LM|CU|U)|HKEY_[A-Z_]{4,20}|CurrentVersion|Session Manager)\b[^"'\n&|;<>]{0,200}[\\/](?:Run(?:Once(?:Ex)?|Services(?:Once)?)?|AppCertDlls)(?![\w-])/i;
/** Languages whose scripts a line carries, each by a word that tells it. */
const SCRIPTS: ReadonlySet<string> = new Set(
  "javascript vbscript mshta node python python3 pythonw py perl ruby php".split(" "),
);
/** PowerShell's own switches that take no value: what follows one is a command, or its next switch. */
const TAKES_NONE = /^[-/]-?(?:no[pnle]\w*|sta|mta)$/;
/** PowerShell's own switches after which it reads a command, or a script's name and what that takes. */
const READS_ON = /^[-/](?:c|co|com|comm|comma|comman|command|commandwithargs|f|fi|fil|file)$/;
const BASH = /^(?:bash|sh|zsh)$/;
/** After its name, bash's switch for a line that it reads: without one it reads a file, or nothing. */
const READS_LINE = /^(?:\.exe)?["']? +(?:-{1,2}[a-z-]+ +)*-[a-z]*c\b/i;

/**
 * What a command may say: that an account was named, with a program that is known to take one or not; that an
 * account comes next; that it sets a variable of cmd's; that it takes a name and then its value; that its host's
 * own switches are read; that the last of PowerShell's takes a value; that it runs a program that it is given.
 */
type Said =
  | "account"
  | "known account next"
  | "account next"
  | "sets"
  | "pairs"
  | "cmd's switches"
  | "powershell's switches"
  | "value next"
  | "launches";
/** The shells that a line may name. */
export type Shell = "cmd" | "powershell" | "bash";

export class Command {
  /** Its programs, and in how many quotes each was named. */
  private readonly programs = new Map<string, number>();
  /** What it says, and in how many quotes. */
  private readonly said = new Map<Said, number>();
  /** The shells that were named, and where. cmd reads the line to its end; another ends with its command. */
  private readonly shells = new Map<Shell, number>();
  /** How many quotes hold the place that is read. */
  depth = 0;
  /** The line carries a script of another language than PowerShell's. */
  isScripted = false;
  /** What runs the line is cmd, and its own switches are not over. */
  private isImagesCmd: boolean;

  /** `runs` is the shell that runs the line, by the event's image. */
  constructor(
    given: readonly string[],
    readonly runs: Shell | null,
  ) {
    for (const tool of given) this.programs.set(tool, -1);
    if (runs === "powershell") this.say("powershell's switches");
    this.isImagesCmd = runs === "cmd";
  }

  /** Another one begins, after the operator `c` in `depth` quotes or after a line break. */
  end(depth: number, c: string): void {
    for (const of of [this.programs, this.said])
      for (const [x, at] of of as Map<string, number>) if (at >= depth) of.delete(x as never);
    this.isImagesCmd = false;
    // `;` parts what PowerShell and bash read, and an `&` that cmd reads parts them from it.
    if (c === ";" || !this.reads("cmd")) return;
    for (const [x, at] of this.shells) if (at >= depth && x !== "cmd") this.shells.delete(x);
  }

  say(x: Said): void {
    this.said.set(x, this.depth);
  }
  unsay(x: Said): void {
    this.said.delete(x);
  }
  says(x: Said): boolean {
    return this.said.has(x);
  }
  /** Whether a shell reads what stands here, as far as the line and its image tell. */
  reads(shell: Shell): boolean {
    return this.runs === shell || this.shells.has(shell);
  }

  /** A program or a command was read, `rest` being what stands after it; `isQuoted` when quotes hold it alone. */
  program(stem: string, rest: string, isQuoted: boolean): void {
    const depth = Math.max(0, this.depth - (isQuoted ? 1 : 0));
    const tool = toolOf(stem);
    this.programs.set(stem, depth);
    const isBash = stem === "wsl" || (BASH.test(stem) && READS_LINE.test(rest));
    const shell = tool === "cmd" || tool === "powershell" ? tool : isBash ? "bash" : null;
    if (shell !== null && !this.shells.has(shell)) this.shells.set(shell, depth);
    const says = (x: Said, isSo: boolean): void => {
      if (isSo) this.said.set(x, depth);
      else this.unsay(x);
    };
    says("sets", stem === "set");
    says("cmd's switches", tool === "cmd");
    says("powershell's switches", tool === "powershell");
    if (NAME_THEN_VALUE.has(stem)) this.say("pairs");
    if (LAUNCHERS.has(stem)) says("launches", true);
    this.word(stem);
  }
  /** An argument was read, of whatever kind: PowerShell's own switches end at the first that none of them takes. */
  argument(isSwitch: boolean): void {
    if (isSwitch) this.say("value next");
    else if (this.says("value next")) this.unsay("value next");
    else this.unsay("powershell's switches");
  }
  /** Any other word was. */
  word(low: string): void {
    if (SCRIPTS.has(low)) this.isScripted = true;
    if (low === "$env:comspec" || low === "%comspec%") {
      this.say("cmd's switches");
      this.shells.set("cmd", this.depth);
    }
  }
  member(low: string): void {
    if (NAME_THEN_VALUE.has(low)) this.say("pairs");
  }
  switched(low: string): void {
    if (TAKES_NONE.test(low)) this.unsay("value next");
    if (READS_ON.test(low)) this.unsay("powershell's switches");
    if (/^\/[ckr]$/.test(low)) {
      this.unsay("cmd's switches");
      this.isImagesCmd = false;
    }
  }

  get names(): Iterable<string> {
    return this.programs.keys();
  }
  /** Whether cmd's own switches are read: after its name, or by the image alone. */
  get hasCmdsSwitches(): "named" | "image" | null {
    return this.says("cmd's switches") ? "named" : this.isImagesCmd ? "image" : null;
  }

  /**
   * Whether the switch `l` takes a value whose name stands apart from it in the command, `own`, and says that it
   * is a secret: `/v Password /d x`, `-Name Token -Value x`.
   */
  takesNamed(l: string, own: () => string): boolean {
    const isPowerShells = this.reads("powershell") && /^-v(?:a(?:l(?:ue?)?)?)?$/.test(l);
    if (!isPowerShells && !/^[-/]d$/.test(l)) return false;
    const names = own().matchAll(isPowerShells ? OF_POWERSHELL : OF_REG);
    return [...names].some((m) => namesSecret((m[1] ?? m[2]) as string));
  }
}

/** Whether a text names a key of the registry whose values Windows runs, whatever they are called. */
export const namesRunKey = (s: string): boolean => RUN_KEY.test(s);
