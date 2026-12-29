import { expect, test } from "vitest";
import { clear, says } from "./support.js";

// SPEC-038, aifilter_ac_001: where a thing of a line ends, asked of every shell and of all that a command says. One
// rule answers for all of it, so each kind of sign is tried with each thing. A failure says the shell, the thing and
// the sign, and never the line.
const WINDOWS = "C:\\Windows\\System32\\";
const SHELLS: Record<string, string> = {
  cmd: `${WINDOWS}cmd.exe`,
  PowerShell: `${WINDOWS}WindowsPowerShell\\v1.0\\powershell.exe`,
  bash: "C:\\Program Files\\Git\\bin\\bash.exe",
  none: "",
};

/** What a command says of a value further on: what stands before the sign, and what after it. */
const SAID: Record<string, [before: string, after: string]> = {
  "its program's switch for a secret": ["psexec \\\\qz", "-p tasklist"],
  "its account, and then the password": ["tool.exe -u qz", "-p tasklist"],
  "the name of a value": ["reg add HKLM\\qz /v Password", "/d tasklist"],
  "the name of a value, after it": ["reg add HKLM\\qz /d tasklist", "/v Password"],
  "that a name and its value follow": ["setx /m", "TOKEN tasklist"],
  "that an account follows": ["curl -u", "qz:tasklist"],
};
/** The same that nobody but PowerShell gets. */
const IN_POWERSHELL: typeof SAID = {
  "a parameter's name": ["Set-ItemProperty HKLM:\\qz -Name Token", "-Value tasklist"],
  "a parameter's name, cut short": ["sp HKLM:\\qz -n Token", "-va tasklist"],
};

/** Each sign, and whether it ends a command of the shell. */
const SIGNS: Record<string, Record<string, [sign: string, ends: boolean]>> = {
  cmd: {
    "one ampersand": [" & ", true],
    "an ampersand glued": ["& ", true],
    "two of them": [" && ", true],
    "a bar": [" | ", true],
    "two bars": [" || ", true],
    "a line break": ["\n", true],
    "a caret that is escaped, and an ampersand": [" ^^& ", true],
    "a backtick before it": [" `& ", true],
    "in single quotes, which are letters": [" 'a & b' ", true],
    "after a quote that a backslash escapes for no cmd": [' "\\" & ', true],
    "an ampersand escaped": [" ^& ", false],
    "a bar escaped": [" ^| ", false],
    "in quotes": [' "a & b" ', false],
    "in quotes, a bar": [' "a|b" ', false],
    "a semicolon": [" ; ", false],
    "a redirection of errors": [" 2>&1 ", false],
    "a redirection": [" > qz ", false],
    "a line that goes on": [" ^\n ", false],
    "a line of two characters that goes on": [" ^\r\n ", false],
  },
  PowerShell: {
    "a semicolon": ["; ", true],
    "a bar": [" | ", true],
    "an ampersand": [" & ", true],
    "a line break": ["\n", true],
    "a semicolon escaped": [" `; ", false],
    "an ampersand escaped": [" `& ", false],
    "in quotes": [' "a; b" ', false],
    "in single quotes": [" 'a; b' ", false],
    "in single quotes, a bar": [" 'a|b' ", false],
    "a line that goes on": [" `\n ", false],
  },
  bash: {
    "a semicolon": ["; ", true],
    "two ampersands": [" && ", true],
    "a bar": [" | ", true],
    "a line break": ["\n", true],
    "a semicolon escaped": [" \\; ", false],
    "in quotes": [' "a; b" ', false],
    "in single quotes": [" 'a & b' ", false],
    "a line that goes on": [" \\\n ", false],
  },
  none: {
    "an ampersand": [" & ", true],
    "a bar": [" | ", true],
    "a line break": ["\n", true],
    "an ampersand escaped": [" ^& ", false],
    "an ampersand after a backtick": [" `& ", false],
    "a semicolon": [" ; ", false],
    "in quotes": [' "a & b" ', false],
    "a line that goes on": [" ^\n ", false],
    "a line that goes on for PowerShell": [" `\n ", false],
    "a line that goes on for bash": [" \\\n ", false],
  },
};
const told = (line: string, image: string): boolean =>
  says(clear(line, { image_file_name: image }), "tasklist");

test("aifilter_ac_001 (the ends): what a command says ends with it, at each sign of each shell and at no other", () => {
  const faults: string[] = [];
  let tried = 0;
  for (const [shell, signs] of Object.entries(SIGNS))
    for (const [thing, [before, after]] of Object.entries(
      shell === "PowerShell" ? { ...SAID, ...IN_POWERSHELL } : SAID,
    ))
      for (const [name, [sign, ends]] of Object.entries(signs)) {
        // What stands between a switch and its value is the value: nothing but a line that goes on.
        if (/follow/.test(thing) && !ends && !/goes on/.test(name)) continue;
        tried += 1;
        if (told(`${before}${sign}${after}`, SHELLS[shell] as string) !== ends)
          faults.push(`${shell}, ${thing}, ${name}`);
      }
  expect(faults).toEqual([]);
  expect(tried).toBeGreaterThan(200);
});

test("aifilter_ac_001 (the ends): the same in a shell that the line itself names, and past it", () => {
  const cmd = (line: string): boolean => told(line, SHELLS.cmd as string);
  const cases: [name: string, line: string, told: boolean][] = [
    ["in cmd's quotes", 'cmd /c "psexec \\\\qz & x -p tasklist"', true],
    ["in cmd's quotes, escaped", 'cmd /c "psexec \\\\qz ^& x -p tasklist"', false],
    ["in quotes inside them", 'cmd /c "psexec \\\\qz \\"a & b\\" -p tasklist"', false],
    ["in both", 'cmd /c "sqlcmd -S \\"a;b\\" -P tasklist & hostname"', false],
    ["what cmd's quotes held goes on past them", 'cmd /c "sqlcmd -S a" -P tasklist', false],
    ["PowerShell's sign in its quotes", 'powershell -c "psexec \\\\qz; x -p tasklist"', true],
    ["its text in them", "powershell -c \"psexec \\\\qz 'a; b' -p tasklist\"", false],
    ["cmd's sign ends PowerShell too", "powershell -c x & psexec \\\\qz 'a & b' -p tasklist", true],
    ["bash's sign in its quotes", 'bash -c "psexec \\\\qz; x -p tasklist"', true],
    ["bash as a name alone, which reads no line", "psexec \\\\qz -u bash ^& x -p tasklist", false],
    ["a semicolon past PowerShell", "powershell -c x & psexec \\\\qz ; -p tasklist", false],
  ];
  expect(cases.filter(([, line, is]) => cmd(line) !== is).map(([name]) => name)).toEqual([]);
});

test("aifilter_ac_001 (the ends): a value goes to the end of its own quotes, and past no other sign", () => {
  const cases: [name: string, shell: string, line: string, told: boolean][] = [
    ["in quotes", "cmd", 'tool.exe --password "a & tasklist"', false],
    ["in quotes with the name", "cmd", 'tool.exe "--password=a & tasklist"', false],
    ["in quotes, a semicolon", "PowerShell", 'x -Password "a; tasklist"', false],
    ["in single quotes", "PowerShell", "x -Password 'a & tasklist'", false],
    ["escaped", "cmd", "tool.exe --password a^&tasklist", false],
    ["an account's, in quotes", "cmd", 'curl -u "a&b:tasklist"', false],
    ["an account's password", "cmd", 'curl -u "a:b&tasklist"', false],
    ["in quotes that nobody closes", "cmd", 'tool.exe --password "a & tasklist', true],
    ["in no quotes", "cmd", "tool.exe --password a&tasklist", true],
    ["in single quotes, for cmd", "cmd", "tool.exe --password 'a & tasklist'", true],
    ["in a shell's quotes", "cmd", 'cmd /c "tool.exe --password a & tasklist"', true],
    [
      "in quotes after another program's switch",
      "cmd",
      'cmd /c q /c "a" --password "a & tasklist"',
      false,
    ],
    ["in the line that PowerShell runs", "cmd", 'powershell -nop "--password x; tasklist"', true],
    ["in the line that bash runs", "none", 'bash -lc "--password x; tasklist"', true],
    ["in quotes that carets escape", "cmd", 'tool.exe --password ^"a & tasklist^"', true],
    ["in quotes that end in a caret", "cmd", 'tool.exe --password "a^" & tasklist"', true],
    ["in what a script takes", "cmd", 'powershell -File q.ps1 "--password=x;tasklist"', false],
    ["in cmd's variable, in quotes with it", "cmd", 'cmd /c set "token=q & tasklist"', false],
    [
      "past a quote that cmd takes for the last",
      "cmd",
      'tool.exe --password "\\"&tasklist&"',
      true,
    ],
    ["an address in quotes that closed before it", "cmd", 'echo ""x://&tasklist"', true],
    ["an address in its own", "cmd", 'curl "https://h.example/a&tasklist"', false],
    [
      "an address that cmd reads, before a name",
      "cmd",
      "curl https://h.example/a&tasklist=/v",
      true,
    ],
    ["an address, escaped", "cmd", "curl https://h.example/a^&tasklist", false],
  ];
  const wrong = cases.filter(([, shell, line, is]) => told(line, SHELLS[shell] as string) !== is);
  expect(wrong.map(([name]) => name)).toEqual([]);
});
