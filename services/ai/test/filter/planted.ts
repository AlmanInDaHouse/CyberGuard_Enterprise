/**
 * Two properties of a line that somebody hostile writes (SPEC-038, aifilter_ac_001), each over lines made from a
 * seed: a word of the list that stands where a secret does is not told, and a program of the list that stands
 * where the line runs one is told, or the event gives no text. A listed word is what can leave: one that nobody
 * knows never does.
 */
import { filterEvent } from "../../src/filter/index.js";
import { hostile } from "./hostile.js";
import { readList } from "./list.js";
import { FACTS, PLACEHOLDER, launch, random, says, shell } from "./support.js";

const B = "\\";
const encoded = (script: string): string => Buffer.from(script, "utf16le").toString("base64");

export interface Planted {
  /** The kind of place, by its name. */
  place: string;
  line: string;
  /** What is planted there. */
  word: string;
}

type Pick = <T>(of: readonly T[]) => T;

const W = readList();
/** Every program that passes anywhere by its name with no ending. */
const PROGRAMS = Object.keys(W.bare).filter(
  (x) => /^[a-z][a-z0-9]{3,}$/i.test(x) && Object.keys(W.files).includes(`${x}.exe`),
);
const listed = [
  Object.keys(W.after.net ?? {}),
  // A key that Windows runs from says that what a line gives it is told.
  Object.keys(W.path).filter((x) => !/^run|^appcertdlls$/i.test(x)),
  Object.keys(W.domain),
];
/** What stands before or after a command, and says nothing of the planted word. */
function around(pick: Pick, int: (n: number) => number): string {
  const letters = "abcdefghijkmnopqrstuvwxyz";
  const any = (n: number): string =>
    Array.from({ length: n }, () => letters[int(letters.length)]).join("");
  return pick<() => string>([
    () => `echo ${any(4)}`,
    () => `dir C:${B}${any(5)}${B}${any(3)}`,
    () => `type "C:${B}${any(3)} ${any(4)}${B}${any(3)}.txt"`,
    () => `curl https://${pick(listed[2] as string[])}/${any(4)}?${any(2)}=${any(3)}`,
    () => `curl -u ${any(4)}:${any(5)} https://h.example/${any(3)}`,
    () => `net use ${B}${B}${any(4)}${B}C$ /user:${any(3)}${B}${any(4)} ${any(6)}`,
    () => `reg add HKCU${B}${pick(listed[1] as string[])} /v Token /d ${any(4)}`,
    () => `set password=${any(5)}`,
    () => `tool.exe --token ${any(8)} -p ${any(4)}`,
    () => `tool.exe -u ${any(4)} -p "${any(3)} ${any(4)}"`,
    () => `dir ${B}${B}${any(5)}`,
    () => `echo x://${any(3)}`,
    () => `start "" "https://h.example/${any(3)}"`,
    () => `tool.exe HKLM:/Software/${any(4)}/Secret=${any(4)}`,
    () => `tool.exe @C:${B}${any(3)}${B}password`,
    () => `rem ${pick(listed[0] as string[])} ${any(3)}`,
    () => `psexec ${B}${B}${any(4)} -u ${any(3)} -p ${any(4)} ${any(3)}.exe`,
    () => `openssl enc -k ${any(5)} -in ${any(3)}`,
  ])();
}

/** The places where a line runs a program, each with what it stands between. */
const RUNS: Record<string, (before: string, program: string, after: string) => string> = {
  "after one ampersand": (x, p, y) => `cmd /c ${x}&${p} ${y}`,
  "after two": (x, p, y) => `cmd /c ${x}&&${p}&&${y}`,
  "after a bar": (x, p) => `cmd /c ${x}|${p}`,
  "after two bars": (x, p) => `cmd /c ${x} || ${p}`,
  "after a semicolon of PowerShell's": (x, p) => `powershell -c "${x.replaceAll('"', "'")};${p}"`,
  "on another line": (x, p, y) => `${x}\n${p} ${y}`,
  "in the shell's quotes": (x, p) => `cmd /c "${x} & ${p}"`,
  "in two shells' quotes": (x, p) => `cmd /c "cmd /c ${B}"${x.replaceAll('"', "")} & ${p}${B}""`,
  "after cmd's glued switch": (x, p) => `${x} & cmd /c${p}`,
  "with no blank before it": (x, p) => `${x}&cmd/c${p}`,
  "in brackets": (x, p) => `cmd /c (${x})&(${p})`,
  "by its path": (x, p, y) => `${x} & C:${B}Windows${B}System32${B}${p} ${y}`,
  "by its path in quotes, with what it takes": (x, p) =>
    `${x} & schtasks /tr "C:${B}Windows${B}System32${B}${p} qz"`,
  "in PowerShell's own quotes": (_, p) => `powershell -c "Start-Process '${p}'"`,
  "held by a variable of cmd's": (_, p) => `cmd /c "set token=${p}&call %token%"`,
  "in the row of cmd's for": (_, p) => `cmd /c for %i in (qz pass=${p}) do %i`,
  "in a script": (_, p) => `powershell -nop -enc ${encoded(`Get-Date;${p}`)}`,
  "in a script in quotes, parted": (_, p) => {
    const script = encoded(`Get-Date; ${p}`);
    return `powershell -enc "${script.slice(0, 9)} ${script.slice(9)}"`;
  },
  "in a script behind escaped quotes": (_, p) => `cmd /c "powershell -enc ${B}"${encoded(p)}${B}""`,
  "on the line after a script in a quote that nobody closes": (_, p) =>
    `qz.exe -enc "${encoded("Get-Date; qz")}\n${p} /all`,
  "in a script of a row": (_, p) => `powershell Start-Process pwsh '-nop','-enc','${encoded(p)}'`,
  "in a script with another alphabet": (_, p) =>
    `powershell -enc ${encoded(`${String.fromCharCode(0x4e2d, 0x6587).repeat(9)};${p}`)}`,
  "after another program's switch for a secret": (_, p) => `redis-cli & pcalua -a ${p}`,
  "of a task": (_, p) => `schtasks /create /tn qz /tr "${p} qz" /sc onlogon`,
  "of a task, in escaped quotes": (_, p) =>
    `schtasks /create /tn qz /tr "cmd /c ${B}"${p} qz${B}""`,
  "of a service": (x, p) => `${x} & sc create qz binPath= "cmd /c ${p}"`,
  "of a value that runs at the start": (_, p) =>
    `reg add HKCU${B}qz${B}Run /v Password /d "C:${B}Windows${B}System32${B}${p} qz"`,
  "the same by its name": (_, p) => `reg add HKCU${B}qz${B}Run /v Token /d "${p} qz"`,
  "by WMI": (_, p) => `wmic process call create "${p} qz"`,
  "for each file": (_, p) => `forfiles /m qz /c "cmd /c ${p}"`,
  "as another user": (_, p) => `runas /user:qz "${p} qz"`,
  "on another computer": (_, p) => `psexec ${B}${B}qz -u qz -p qzqz ${p}`,
  "behind start": (x, p) => `${x} & start /b ${p}`,
  "behind a test of cmd's": (x, p) => `${x} & cmd /c if 1==1 ${p}`,
  "in cmd's brackets, after another": (x, p) => `cmd /c (${x}&${p})`,
  "after cmd's glued switches": (x, p) => `${x} & cmd /v:on/q/c${p}`,
  "behind PowerShell's call": (_, p) => `powershell -c "& '${p}' qz"`,
  "in what PowerShell puts together": (_, p) => `powershell -c "$qz=$(${p})"`,
  "a secret's command in PowerShell": (_, p) => `powershell -c "$token=${p} qz"`,
  "after a secret of PowerShell's": (_, p) => `powershell -c "$token='qzqz';${p}"`,
  "by a library": (_, p) => `rundll32 shell32.dll,ShellExec_RunDLL ${p}`,
  "in bash": (_, p) => `bash -c "${p} qz"`,
  "after a package's address": (_, p) => `msiexec /i https://h.example/qz.msi&${p}`,
  "after a folder in quotes": (_, p) => `"C:${B}qz qz${B}qz.exe" "C:${B}qz z"&${p}`,
  "after a key": (_, p) => `reg query HKCU${B}qz${B}Password&${p}`,
  "after a file and its sign": (_, p) => `curl -d @C:${B}qz${B}token&${p}`,
  "after a computer behind the kernel's name": (_, p) =>
    `dir ${B}${B}?${B}GLOBALROOT${B}Device${B}Mup${B}qz&${p}`,
  "after a folder named as a secret": (_, p) => `start /d C:${B}qz${B}token ${p} qz`,
  "after one with a sign": (_, p) => `psexec -w C:${B}pwd= ${p}`,
  "under a key that Windows runs": (_, p) => `reg add HKCU${B}qz${B}Run /v Token /d "qz.exe ${p}"`,
  "under one, in a bracket": (_, p) => `powershell -c "sp HKCU:${B}qz${B}Run Token ('${p} qz')"`,
  "after a verb that a variable of cmd's holds": (_, p) =>
    `cmd /c "set token=start ${p}&call %token%"`,
  "after a caret that is escaped": (x, p) => `cmd /c ${x} ^^&${p}`,
  "after an address with a quoted text before it": (_, p) => `cmd /c echo ""x://qz&${p}"`,
  "after one, as a name of its query": (_, p) => `cmd /c curl https://h.example/qz?a&${p}=1`,
  "in a script whose switch has quotes": (_, p) => `powershell -"e"nc ${encoded(`qz;${p}`)}`,
  "in a script on the line after its switch": (_, p) => `powershell -enc\n${encoded(`qz;${p}`)}`,
  "past quotes that cmd takes for closed": (_, p) => `cmd /c tool.exe --password "${B}"&${p}&"`,
};

/** The places where a secret stands, the value being a word of the list. */
const HOLDS: Record<string, (word: string) => string> = {
  "after a name in a key of the registry": (w) => `qz.exe HKCU:${B}qz${B}Password=${w}`,
  "after a key with slashes, and a blank": (w) => `qz.exe HKLM:/Software/qz/Token ${w}`,
  "after a file and its sign": (w) => `curl -d @C:${B}qz${B}password=${w} https://h.example`,
  "after a path behind the kernel's signs": (w) => `qz.exe ${B}${B}?${B}C:${B}qz${B}secret=${w}`,
  "after a shadow copy's": (w) =>
    `qz.exe ${B}${B}?${B}GLOBALROOT${B}Device${B}HarddiskVolumeShadowCopy1${B}pwd:${w}`,
  "after a path of the network": (w) => `qz.exe ${B}${B}qz${B}qz${B}Password=${w}`,
  "after an account, in its quotes": (w) => `curl -u "qz:qz ${w}" https://h.example`,
  "after an account behind an escaped quote": (w) =>
    `cmd /c "curl -u ${B}"qz:${w}${B}" https://h.example"`,
  "after an account of a row": (w) => `powershell Start-Process curl '-u','qz:${w}'`,
  "after no account": (w) => `curl -u :${w} https://h.example`,
  "after the next switch of an account": (w) => `cmd /c "qz.exe -u ${B}"qz${B}" -p ${w}"`,
  "whose name is another argument": (w) => `reg add HKLM${B}qz /v DefaultPassword /d ${w}`,
  "before its name": (w) => `reg add HKLM${B}qz /d ${w} /v "Password"`,
  "of PowerShell's, by its name": (w) =>
    `powershell Set-ItemProperty HKLM:${B}qz -Name Token -Value ${w}`,
  "of PowerShell's, by its place": (w) => `powershell -c "sp HKLM:${B}qz Password ${w}"`,
  "of a variable that lasts": (w) => `setx API_KEY "${w}"`,
  "of a member that sets one": (w) =>
    `powershell [Environment]::SetEnvironmentVariable('TOKEN','${w}')`,
  "of a tool, glued to its switch": (w) => `7z a -p"${w}" qz.7z qz`,
  "of a tool, with the other lead": (w) => `schtasks -create -tn qz -ru qz -rp ${w}`,
  "of a tool's own switch": (w) => `chisel client --auth qz:${w} h.example`,
  "in a header": (w) => `curl -H "Authorization: Bearer ${w}" https://h.example`,
  "in a script's header": (w) =>
    `pwsh --enc ${encoded(`iwr https://h.example -Headers @{Authorization='Bearer ${w}'}`)}`,
  "after a sign in the command's own quotes": (w) => `sqlcmd -S "qz;qz" -P ${w}`,
  "past a sign that is escaped": (w) => `psexec ${B}${B}qz ^& -p ${w}`,
  "past a line that goes on": (w) => `psexec ${B}${B}qz -u qz ^\n -p ${w}`,
  "past one of PowerShell's": (w) => `powershell -c "psexec ${B}${B}qz \`\n -p ${w}"`,
  "past a sign in the key's quotes": (w) => `reg add "HKLM${B}qz${B}q&z" /v Password /d ${w}`,
  "past a sign in quotes, before its name": (w) => `reg add HKLM${B}qz /d "qz|${w}" /v Password`,
  "past a sign in its own quotes": (w) => `qz.exe --password "qz & ${w}"`,
  "on the line after its switch": (w) => `powershell -enc\n${encoded(`qz.exe --password ${w}`)}`,
  "after an account with a sign in it": (w) => `curl -u "q&z:${w}" https://h.example`,
  "after an account that is a variable": (w) => `curl -u %USERNAME%:${w} https://h.example`,
  "behind a slash": (w) => `curl -u qz:/${w} https://h.example`,
  "of PowerShell's, by its name cut short": (w) =>
    `powershell Set-ItemProperty HKLM:${B}qz -na Token -v ${w}`,
  "in a path, where no program runs": (w) => `setx API_TOKEN C:${B}${w}`,
  "in the text of a script's call": (w) => `mshta javascript:token=GetObject("qz ${w}").Exec()`,
};

/** Event number `k` of a seed: a program where one runs, or a listed word where a secret stands. */
export function planted(seed: number, of: "programs" | "secrets"): (k: number) => Planted {
  return (k) => {
    const int = random(Math.imul(seed ^ Math.imul(k + 1, 0x9e3779b1), 0x85ebca6b));
    const pick: Pick = (list) => list[int(list.length)] as (typeof list)[number];
    const caseOf = (s: string): string => (int(4) === 0 ? s.toUpperCase() : s);
    /** A program that the rest of the line does not name. */
    const other = (rest: string): string => {
      for (;;) {
        const word = pick(PROGRAMS);
        if (!says(rest.replace(/[A-Za-z0-9+/]{24,}/g, " "), word)) return word;
      }
    };
    const [before, after] = [around(pick, int), around(pick, int)];
    if (of === "programs") {
      const place = pick(Object.keys(RUNS));
      const make = RUNS[place] as (typeof RUNS)[string];
      const word = other(make(before, "", after));
      return { place, word, line: make(before, caseOf(word), after) };
    }
    const place = pick(Object.keys(HOLDS));
    const make = HOLDS[place] as (typeof HOLDS)[string];
    // Or a number short enough to leave, but where one is a port: after `-p`, in a program nobody knows.
    const isNumber = int(3) === 0 && place !== "after the next switch of an account";
    const word = isNumber ? String(100 + int(900)) : other(`${make("")} ${before} ${after}`);
    const line = make(caseOf(word));
    return {
      place,
      word,
      line: pick([line, `${before} & ${line}`, `${line} & ${after}`, `${before}\n${line}`]),
    };
  };
}

/**
 * The same behind a line of the hostile generator that somebody typed before it, in what cmd runs: a program after
 * an operator, or on another line, and a secret in another command. `null` when cmd would read what is planted as a
 * part of that line, by its quotes and its carets; they are counted here and not by the filter. A key that Windows
 * runs from says of the whole line that what it is given is told.
 */
function behind(seed: number, of: "programs" | "secrets"): (k: number) => Planted | null {
  const next = hostile(seed);
  const own = planted(seed, of);
  return (k) => {
    const typed = String(next(k).event.process_command_line ?? "").slice(0, 700);
    const { place, line, word } = own(k);
    if (!isApart(typed, word)) return null;
    const sign = [" & ", "\n", "&", " | "][k % 4] as string;
    const command = of === "programs" ? `${word} qz` : line;
    return {
      place: of === "programs" ? "behind a line" : place,
      word,
      line: typed + sign + command,
    };
  };
}

/**
 * What shows nothing though Unicode counts it as a letter or a mark: the fillers of Hangul, the joiner of graphemes
 * and the signs that pick how the one before them looks.
 */
const UNSEEN = new Set(
  [0x34f, 0x115f, 0x1160, 0x3164, 0xffa0, ...Array.from({ length: 16 }, (_, i) => 0xfe00 + i)].map(
    (code) => String.fromCharCode(code),
  ),
);
/**
 * A line as it reads: without the characters that show nothing, the carets and the backticks. A word may stand in it
 * that nobody typed in one piece.
 */
const asRead = (typed: string): string =>
  [...typed.replace(/[\^`]|(?![\r\n\t])\p{C}/gu, "")].filter((c) => !UNSEEN.has(c)).join("");

/**
 * Whether what stands behind a line is another command for cmd, and the line says nothing of the planted word. It is
 * asked of the line as it reads, but for which quotes are open: a caret changes that.
 */
export function isApart(typed: string, word: string): boolean {
  const read = asRead(typed);
  const scripts = (read.match(/[A-Za-z0-9+/=]{16,}/g) ?? []).map((x) =>
    asRead(Buffer.from(x, "base64").toString("utf16le")),
  );
  // A quote after what cmd takes for its own switch holds the line that it runs.
  const isLines = /\/[ckr]\s*["\u201c-\u201f]/i.test(read);
  if (typed === "" || isLines || isOpen(typed) || /[\\/](?:run|appcert)/i.test(read)) return false;
  return ![read, ...scripts].some((x) => x.toLowerCase().includes(word.toLowerCase()));
}

/** Whether cmd has a quote open at the end of a line, or takes what comes next for a letter. */
function isOpen(typed: string): boolean {
  const last = typed.split(/(?<![\^`])(?:\r\n|\r|\n)/).at(-1) as string;
  let open = false;
  for (let i = 0; i < last.length; i += 1)
    if (last[i] === "^" && !open) i += 1;
    else if (/["\u201c-\u201f]/.test(last[i] as string)) open = !open;
  return open || /[\^`]$/.test(last);
}

/** What a run of them found: the places at fault, how many times each, and the first event's number. */
export function runPlanted(
  seed: number,
  of: "programs" | "secrets",
  count: number,
  isBehind = false,
): { faults: string[]; sent: number; none: number } {
  const next = isBehind ? behind(seed, of) : planted(seed, of);
  const found = new Map<string, { times: number; first: number }>();
  let sent = 0;
  let none = 0;
  for (let k = 0; k < count; k += 1) {
    const event = next(k);
    if (event === null) continue;
    const { place, line, word } = event;
    const r = filterEvent(k % 2 === 0 && !isBehind ? launch(line) : shell(line), FACTS);
    if (!r.sent) {
      none += 1;
      continue;
    }
    sent += 1;
    // The lines of the event's own program and of its parent say nothing of the planted word.
    const text = r.text
      .split("\n")
      .filter((l) => /^(?:command_line|decoded): /.test(l))
      .join("\n")
      .replace(PLACEHOLDER, " ");
    if (says(text, word) === (of === "programs")) continue;
    const at = found.get(place) ?? { times: 0, first: k };
    at.times += 1;
    found.set(place, at);
  }
  const faults = [...found].map(
    ([place, { times, first }]) => `${place}: ${times} times, seed ${seed}, event ${first}`,
  );
  return { faults, sent, none };
}

export const PLACES = { programs: Object.keys(RUNS).length, secrets: Object.keys(HOLDS).length };
