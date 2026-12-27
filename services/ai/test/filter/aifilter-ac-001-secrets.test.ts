import { describe, expect, test } from "vitest";
import type { AiEvent } from "../../src/filter/index.js";
import { field, fixture, launch, line, random, says, textOf, wrong } from "./support.js";

// SPEC-038 §Requirements F5, by hand: where the value of a secret begins, where it ends, and what stands
// there and is none. Two rules decide each case: a value that is a secret goes, and what a line runs is
// never hidden. The secrets are words of the list that pass anywhere, so that one that stays is seen.

type Row = [name: string, typed: string, reads: string];
/** The names of the rows that do not read as written, each put by `inside` into a line of its own. */
const unlike = (
  rows: Row[],
  inside: (x: string) => string = (x) => x,
  read: (typed: string) => string = line,
): string[] =>
  wrong(
    rows.map(([name, typed, reads]) => ({ name, typed: inside(typed), reads: inside(reads) })),
    (c) => read(c.typed) === c.reads,
  );

/** A script as it reads once PowerShell has decoded it. */
const script = (text: string): string =>
  field(
    textOf(launch(`powershell -enc ${Buffer.from(text, "utf16le").toString("base64")}`)),
    "decoded",
  );
/** A line with its unknown texts told by that alone. */
const short = (typed: string): string => line(typed).replace(/<text [^<>]*>/g, "<text>");
const inPowerShell = (x: string): string => `powershell -c "${x}"`;
const image = (path: string): Partial<AiEvent> => ({ image_file_name: path });
/** What a variable that the list lacks reads. */
const SOME = "$<text length=1-4 kind=letters entropy=low>";

describe("aifilter_ac_001 (a secret's value): code and no value", () => {
  const CODE: [name: string, typed: string][] = [
    ["a variable", "$matches"],
    ["a variable's member", "$matches.Count"],
    ["a variable's part", "$matches[0]"],
    ["a command in a bracket", "(Get-Date)"],
    ["a command in a bracket, after a blank", "( Get-Date )"],
    ["a program in a bracket", "(tasklist)"],
    ["a program by its path in a bracket", "(%WINDIR%\\System32\\tasklist.exe)"],
    ["a command in two brackets", "((Get-Date))"],
    ["a variable in a bracket", "($matches)"],
    ["a type in a bracket", "([System.Convert]::FromBase64String($matches))"],
    ["a bracket that is run", "$(tasklist)"],
    ["a row of what is run", "@(tasklist)"],
    ["a table", "@{Name='tasklist'}"],
    ["a block", "{ tasklist }"],
    ["a block with no blank", "{tasklist}"],
    ["a type and its member", "[System.Convert]::FromBase64String($matches)"],
    ["a type of another, and its member", "[System.Convert[String]]::FromBase64String($matches)"],
    ["what is run, turned into a type", "[String](tasklist)"],
    ["a variable turned into a type", "[String]$matches"],
  ];

  test("aifilter_ac_001 (a secret's value): in PowerShell what is code stays", () => {
    const rows = CODE.map(([name, code]): Row => [name, code, code]);
    expect(unlike(rows, (x) => inPowerShell(`whoami --password ${x}`))).toEqual([]);
    expect(unlike(rows, (x) => `pwsh -c "whoami --password=${x}"`)).toEqual([]);
    expect(unlike(rows, (x) => `whoami --password ${x}`, script)).toEqual([]);
    // By the image of the process, though its line does not name it. What the list holds for PowerShell
    // alone is not read there, so only what is hidden is asked.
    const stay = (path: string): string[] =>
      CODE.filter(
        ([, code]) => !line(`whoami --password ${code}`, image(path)).includes("<redacted>"),
      ).map(([name]) => name);
    for (const path of [
      "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
      "C:\\Program Files\\PowerShell\\7\\pwsh.exe",
    ])
      expect(stay(path)).toEqual(CODE.map(([name]) => name));
    // Of these, another program's line keeps the one that bash runs too.
    expect(stay("C:\\Windows\\System32\\cmd.exe")).toEqual(["a bracket that is run"]);
  });

  test("aifilter_ac_001 (a secret's value): after a variable of PowerShell's a command stays, and a text or a number goes", () => {
    expect(
      unlike(
        [
          ["a command", "$pass = Get-Date", `${SOME} = Get-Date`],
          ["a program", "$pass = tasklist", `${SOME} = tasklist`],
          ["with no blank", "$pass=tasklist", `${SOME}=tasklist`],
          ["another variable", "$pass = $matches", `${SOME} = $matches`],
          ["a program in a bracket", "$pass = (tasklist)", `${SOME} = (tasklist)`],
          [
            "a variable of the environment",
            "$env:TOKEN = tasklist",
            "$<text length=9-16 kind=symbols entropy=low> = tasklist",
          ],
          [
            "an entry of a table",
            "@{Token = tasklist}",
            "@{<text length=5-8 kind=letters entropy=low> = tasklist}",
          ],
          [
            "another entry of it",
            "@{Id=1; Token=tasklist}",
            "@{Id=1; <text length=5-8 kind=letters entropy=low>=tasklist}",
          ],
          [
            "a text in an entry",
            "@{Token = 'tasklist'}",
            "@{<text length=5-8 kind=letters entropy=low> = '<redacted>'}",
          ],
          ["a text that is added", "$pass += 'tasklist'", `${SOME} += '<redacted>'`],
          [
            "a variable in braces",
            "${env:TOKEN}='tasklist'",
            "${<text length=1-4 kind=letters entropy=low>:<text length=5-8 kind=letters entropy=low>}='<redacted>'",
          ],
          [
            "a command, after one",
            "${TOKEN} = tasklist",
            "${<text length=5-8 kind=letters entropy=low>} = tasklist",
          ],
          ["a number", "$pin = 482", `${SOME} = <redacted>`],
          ["a number with no blank", "$pin=482", `${SOME}=<redacted>`],
          ["a number, and a command", "$pin = 482; tasklist", `${SOME} = <redacted>; tasklist`],
          ["a number in two", "$pin = 482-913", `${SOME} = <redacted>`],
          ["a number with a point", "$pin = 4.8", `${SOME} = <redacted>`],
          ["a number in a bracket", "$pin = (482)", `${SOME} = (<redacted>)`],
          ["a number of a type", "$pin = [int]482", `${SOME} = [int]<redacted>`],
          ["a text", "$pass = 'tasklist'", `${SOME} = '<redacted>'`],
          ["a text in a bracket", "$pass = ('tasklist')", `${SOME} = ('<redacted>')`],
          [
            "a row of texts",
            "$pass = @('tasklist','ipconfig')",
            `${SOME} = @('<redacted>','<redacted>')`,
          ],
          ["a text of a type", "$pass = [string]'tasklist'", `${SOME} = [String]'<redacted>'`],
        ],
        inPowerShell,
      ),
    ).toEqual([]);
  });

  test("aifilter_ac_001 (a secret's value): of a variable of PowerShell's it is each text and number of the expression, wherever it stands", () => {
    const rows: Row[] = [
      ["a sum", "'x' + 'tasklist'", "'<redacted>' + '<redacted>'"],
      ["a sum with a number", "'x' + 482", "'<redacted>' + <redacted>"],
      ["a sum with a variable", "'x' + $matches", "'<redacted>' + $matches"],
      ["a row", "'x', 'tasklist'", "'<redacted>', '<redacted>'"],
      [
        "a form filled",
        "'{0}{1}' -f 'x', 'tasklist'",
        "'<redacted>' -f '<redacted>', '<redacted>'",
      ],
      ["what a text is changed by", "'x'.Trim('tasklist')", "'<redacted>'.Trim('<redacted>')"],
      // It begins with code, which stays.
      ["after a variable", "$matches + 'tasklist'", "$matches + '<redacted>'"],
      ["a row after a variable", "$matches, 'tasklist'", "$matches, '<redacted>'"],
      ["after a part of one", "$matches[0] + 'tasklist'", "$matches[0] + '<redacted>'"],
      ["after a member of one", "$matches.Trim() + 'tasklist'", "$matches.Trim() + '<redacted>'"],
      ["after another variable's sign", "$matches = 'tasklist'", "$matches = '<redacted>'"],
      [
        "after a member of a type",
        "[System.Convert]::ToString(4) + 'tasklist'",
        "[System.Convert]::ToString(4) + '<redacted>'",
      ],
      ["after what is run", "(Get-Date) + 'tasklist'", "(Get-Date) + '<redacted>'"],
      ["after `$(...)`", "$(Get-Date) + 'tasklist'", "$(Get-Date) + '<redacted>'"],
      ["after a table", "@{} + 'tasklist'", "@{} + '<redacted>'"],
      ["after a block", "{Get-Date}, 'tasklist'", "{Get-Date}, '<redacted>'"],
      // And in its middle.
      [
        "around what is run",
        "'x' + (tasklist) + 'ipconfig'",
        "'<redacted>' + (tasklist) + '<redacted>'",
      ],
      ["before a block", "'x' + {tasklist}", "'<redacted>' + {tasklist}"],
      ["in a bracket", "((Get-Date) + 'tasklist').Trim()", "((Get-Date) + '<redacted>').Trim()"],
      [
        "in a text of double quotes, around what is run",
        String.raw`\"a$(Get-Date)tasklist\"`,
        String.raw`\"<redacted>$(Get-Date)<redacted>\"`,
      ],
      // What a command takes is the command's, and so is what a member of anything but a text takes.
      [
        "what a command takes",
        "(Get-Content 'tasklist') + 'x'",
        "(Get-Content 'tasklist') + '<redacted>'",
      ],
      ["with no bracket", "Get-Content 'tasklist'", "Get-Content 'tasklist'"],
      [
        "what a type's member takes",
        "[System.Convert]::ToString('tasklist')",
        "[System.Convert]::ToString('tasklist')",
      ],
      ["what a table holds", "@{Name='tasklist'}", "@{Name='tasklist'}"],
      // It ends at an operator.
      ["up to an operator", "'x' + 'y'; tasklist", "'<redacted>' + '<redacted>'; tasklist"],
    ];
    expect(
      unlike(
        rows.map(([name, x, y]) => [name, `$pass = ${x}`, `${SOME} = ${y}`]),
        inPowerShell,
      ),
    ).toEqual([]);
    const TOKEN = "<text length=5-8 kind=letters entropy=low>";
    expect(
      unlike(
        rows.map(([name, x, y]) => [name, `@{Token = ${x}}`, `@{${TOKEN} = ${y}}`]),
        (x) => inPowerShell(`${x}`),
      ),
    ).toEqual([]);
    expect(
      unlike(
        [
          [
            "around a variable in braces",
            "$pass = 'x' + ${y} + 'tasklist'",
            `${SOME} = '<redacted>' + \${<text length=1-4 kind=letters entropy=low>} + '<redacted>'`,
          ],
          [
            "up to the next parameter",
            "param($pass='x', [string]$matches='tasklist')",
            `param(${SOME}='<redacted>', [String]$matches='tasklist')`,
          ],
          [
            "up to the bracket that holds it",
            "if ($pass = 'x') { tasklist }",
            `if (${SOME} = '<redacted>') { tasklist }`,
          ],
          [
            "up to the end of its table",
            "@{Token='x'} | Out-Null",
            `@{${TOKEN}='<redacted>'} | Out-Null`,
          ],
        ],
        inPowerShell,
      ),
    ).toEqual([]);
    // A parameter takes one value: what a blank parts from it is another's.
    expect(
      unlike(
        [
          [
            "a sum",
            "whoami --password 'x' + tasklist",
            "whoami --password '<redacted>' + tasklist",
          ],
        ],
        inPowerShell,
      ),
    ).toEqual([]);
  });

  test("aifilter_ac_001 (a secret's value): in PowerShell a text is a value in a bracket too, and what it runs is not", () => {
    expect(
      unlike(
        [
          ["a word", "tasklist", "<redacted>"],
          ["a text in a bracket", "('tasklist')", "('<redacted>')"],
          ["a text of two words in a bracket", "('tasklist ipconfig')", "('<redacted>')"],
          ["a row of texts", "@('tasklist','ipconfig')", "@('<redacted>','<redacted>')"],
          ["a text of a type", "[string]'tasklist'", "[String]'<redacted>'"],
          ["a text, and what is run", "'x' + (tasklist)", "'<redacted>' + (tasklist)"],
          ["both in a bracket", "('x'+(tasklist))", "('<redacted>'+(tasklist))"],
          ["the other way round", "((Get-Date)+'tasklist')", "((Get-Date)+'<redacted>')"],
          ["a text glued to another", "'x'+'tasklist' /all", "'<redacted> /all"],
          [
            "a text glued to a bracket",
            "('x')+'tasklist' /all",
            "('<redacted>')+'<redacted>' /all",
          ],
          ["a text, and what is run glued to it", "'x'+(tasklist)", "'<redacted>(tasklist)"],
          ["a text, and what is run right after it", "'x'(tasklist)", "'<redacted>'(tasklist)"],
          // Between double quotes PowerShell runs `$(...)`, and between single ones it does not.
          [
            "what double quotes run",
            String.raw`\"a$(tasklist)\"`,
            String.raw`\"<redacted>$(tasklist)\"`,
          ],
          ["and single ones do not", "'a$(tasklist)'", "'<redacted>'"],
        ],
        (x) => inPowerShell(`whoami --password ${x}`),
      ),
    ).toEqual([]);
  });

  test("aifilter_ac_001 (a secret's value): what bash runs, `$(...)`, stays in any program's line", () => {
    const rows: Row[] = [
      ["alone", "$(tasklist)", "$(tasklist)"],
      ["with its name in quotes", '$("tasklist")', '$("tasklist")'],
      ["after a text", "a$(tasklist)", "<redacted>$(tasklist)"],
      ["after a variable", "$matches$(tasklist)", "<redacted>$(tasklist)"],
      ["between double quotes", '"$(tasklist)"', '"$(tasklist)"'],
      ["between double quotes, after a text", '"a b$(tasklist)"', '"<redacted>$(tasklist)"'],
      // Between single quotes bash runs nothing.
      ["between single quotes", "'$(tasklist)'", "'<redacted>'"],
    ];
    expect(unlike(rows, (x) => `whoami --password ${x} /all`)).toEqual([]);
    expect(unlike(rows, (x) => `whoami --password=${x} /all`)).toEqual([]);
    const inBash = (x: string): string =>
      `bash -c "whoami --password ${x.replaceAll('"', '\\"')} /all"`;
    expect(unlike(rows, inBash)).toEqual([]);
    // PowerShell's own as well, whatever is in it.
    const own: Row[] = [
      ["a text in it", "$('tasklist')", "$('tasklist')"],
      [
        "a sum in it",
        "$('a' + 'tasklist')",
        "$('<text length=1-4 kind=letters entropy=low>' + 'tasklist')",
      ],
      ["in a bracket, after a text", "('a' + $('tasklist'))", "('<redacted>' + $('tasklist'))"],
      ["between single quotes", "'$(tasklist)'", "'<redacted>'"],
    ];
    expect(unlike(own, (x) => inPowerShell(`whoami --password ${x}`))).toEqual([]);
    expect(
      unlike(
        [["after a variable's sign", "$pass = $('tasklist')", `${SOME} = $('tasklist')`]],
        inPowerShell,
      ),
    ).toEqual([]);
    expect(
      unlike([
        [
          "with the quote before the name",
          'whoami "--password=a$(tasklist)"',
          'whoami "--password=<redacted>$(tasklist)"',
        ],
        [
          "the same, after a blank",
          'whoami "--password $(tasklist)"',
          'whoami "--password $(tasklist)"',
        ],
        [
          "in a brace",
          "whoami --password={a $(tasklist)}",
          "whoami --password=<redacted> $(tasklist)}",
        ],
      ]),
    ).toEqual([]);
  });

  test("aifilter_ac_001 (a secret's value): in any other program's line a bracket and a `$` are a value", () => {
    const rows: Row[] = [
      ["a variable", "$matches", "<redacted>"],
      ["a command in a bracket", "(Get-Date)", "<redacted>"],
      ["a program in a bracket", "(tasklist)", "<redacted>"],
      ["a variable in a bracket", "($matches)", "<redacted>"],
      ["a row", "@(tasklist)", "<redacted>"],
      ["a table", "@{Name='tasklist'}", "<redacted>"],
      ["a block", "{ tasklist }", "<redacted>"],
      ["a type and its member", "[System.Convert]::ToString", "<redacted>"],
      ["a text in a bracket", '("tasklist")', "<redacted>"],
      ["a quote inside", 'a"tasklist ipconfig"', "<redacted>"],
    ];
    expect(unlike(rows, (x) => `whoami --password ${x}`)).toEqual([]);
    expect(unlike(rows, (x) => `whoami --password=${x} /all`)).toEqual([]);
    expect(
      unlike([
        [
          "a name with a `$`",
          "whoami $token=tasklist",
          "whoami $<text length=5-8 kind=letters entropy=low>=<redacted>",
        ],
        [
          "before PowerShell is named, and after",
          'whoami --password (Get-Date) & powershell -c "whoami --password (Get-Date)"',
          'whoami --password <redacted> & powershell -c "whoami --password (Get-Date)"',
        ],
      ]),
    ).toEqual([]);
  });

  test("aifilter_ac_001 (a secret's value): a variable of cmd's stays in any program's line, and what is glued to it goes", () => {
    const rows: Row[] = [
      ["alone", "%USERNAME%", "%USERNAME%"],
      ["with a word after it", "%USERNAME%tasklist", "<redacted>"],
      ["with a sign and a word", "%USERNAME%-tasklist", "<redacted>"],
    ];
    for (const form of ["whoami --password ", "whoami --password=", "pwsh whoami --password "])
      expect(
        unlike(rows, (x) => `${form}${x} & ipconfig`),
        form,
      ).toEqual([]);
    expect(
      unlike([
        ["in quotes", 'whoami "--password=%USERNAME%"', 'whoami "--password=%USERNAME%"'],
        [
          "in quotes, and a word",
          'whoami "--password=%USERNAME% tasklist"',
          'whoami "--password=<redacted>"',
        ],
      ]),
    ).toEqual([]);
  });
});

describe("aifilter_ac_001 (a secret's value): its end", () => {
  test("aifilter_ac_001 (a secret's value): what is glued to the quote that closes it is a part of it", () => {
    expect(
      unlike([
        ["a word", 'whoami --password "a"tasklist /all', 'whoami --password "<redacted> /all'],
        [
          "another text",
          'whoami --password "a"x"tasklist b" /all',
          'whoami --password "<redacted> /all',
        ],
        [
          "after the quote before the name",
          'whoami "--password=a"tasklist /all',
          'whoami "--password=<redacted> /all',
        ],
        [
          "a text in the other quotes",
          `whoami --password "a"'tasklist b' /all`,
          'whoami --password "<redacted> /all',
        ],
        [
          "the other way round",
          `whoami --password 'a'"tasklist b" /all`,
          "whoami --password '<redacted> /all",
        ],
        [
          "three of them",
          `whoami --password "a"'b c'"tasklist d" /all`,
          'whoami --password "<redacted> /all',
        ],
        [
          "with a word between",
          `whoami --password "a"b'tasklist c' /all`,
          'whoami --password "<redacted> /all',
        ],
        [
          "with a word before",
          `whoami --password=a"b c"'tasklist d' /all`,
          "whoami --password=<redacted> /all",
        ],
        [
          "with the quote before the name",
          `whoami "--password=a"'tasklist b' /all`,
          'whoami "--password=<redacted> /all',
        ],
        [
          "inside others",
          String.raw`cmd /c "whoami --password \"a\"'tasklist b' /all"`,
          String.raw`cmd /c "whoami --password \"<redacted> /all"`,
        ],
        [
          "a word after a brace",
          "whoami --password={a b}tasklist /all",
          "whoami --password=<redacted> /all",
        ],
        // What parts two elements, or closes what holds them, is not glued.
        [
          "a comma before the other quotes",
          `whoami --password "a",'tasklist b'`,
          `whoami --password "<redacted>",'tasklist <text length=1-4 kind=letters entropy=low>'`,
        ],
        [
          "a comma",
          'whoami {"password":"a","tasklist":1}',
          'whoami {"<text length=5-8 kind=letters entropy=low>":"<redacted>","tasklist":1}',
        ],
        [
          "a bracket",
          "whoami f(password='a')tasklist",
          "whoami <text length=1-4 kind=letters entropy=low>(<text length=5-8 kind=letters entropy=low>='<redacted>')tasklist",
        ],
      ]),
    ).toEqual([]);
  });

  test("aifilter_ac_001 (a secret's value): what opens and nobody closes takes no other argument in", () => {
    expect(
      unlike([
        [
          "an apostrophe",
          "whoami --password it's tasklist",
          "whoami --password <redacted> tasklist",
        ],
        ["one before it", "whoami --password 'a tasklist", "whoami --password <redacted> tasklist"],
        ["a brace", "whoami --password={a tasklist", "whoami --password=<redacted> tasklist"],
        [
          "a quote deeper than the line's own",
          String.raw`cmd /c "whoami --password=a\\\"b \"tasklist x\""`,
          String.raw`cmd /c "whoami --password=<redacted> \"tasklist <text length=1-4 kind=letters entropy=low>\""`,
        ],
        // Closed further on, though an operator stands before.
        [
          "closed after an operator",
          "whoami --password 'a tasklist & x'",
          "whoami --password '<redacted> & <text length=1-4 kind=letters entropy=low>'",
        ],
      ]),
    ).toEqual([]);
  });

  test("aifilter_ac_001 (a secret's value): what the first filter hid is a part of it", () => {
    expect(
      unlike([
        ["alone", "whoami --password <redacted> /all", "whoami --password <redacted> /all"],
        [
          "with the rest glued",
          "whoami --password=<redacted>tasklist",
          "whoami --password=<redacted>",
        ],
        [
          "in quotes, with the rest",
          'whoami --password "<redacted> tasklist" /all',
          'whoami --password "<redacted>" /all',
        ],
        [
          "in an expression of PowerShell's, with a word after it",
          "powershell -c \"$pass = '<redacted>'<redacted> tasklist\"",
          `powershell -c "${SOME} = '<redacted>'<redacted> <redacted>"`,
        ],
        [
          "in a bracket of PowerShell's, with the rest",
          "powershell -c \"$pass = @( '<redacted>', 'tasklist' )\"",
          `powershell -c "${SOME} = @( '<redacted>', '<redacted>' )"`,
        ],
      ]),
    ).toEqual([]);
  });

  test("aifilter_ac_001 (a secret's value): in a connection's text a brace holds it, in PowerShell too", () => {
    const text = "Uid=a;Pwd={tasklist;ipconfig};App=b";
    const reads = "<text>=<text>;<text>=<redacted>;<text>=<text>";
    expect(
      unlike(
        [
          ["of another program", `whoami "${text}"`, `whoami "${reads}"`],
          ["of PowerShell", inPowerShell(`whoami '${text}'`), inPowerShell(`whoami '${reads}'`)],
        ],
        (x) => x,
        short,
      ),
    ).toEqual([]);
  });

  test("aifilter_ac_001 (a secret's value): after cmd's `set` it goes on to the end of the command, and of no other", () => {
    expect(
      unlike(
        [
          ["two words", "cmd /c set password=a tasklist", "cmd /c set <text>=<redacted>"],
          ["quotes in it", 'cmd /c set password="a b" tasklist', "cmd /c set <text>=<redacted>"],
          [
            "another command",
            "cmd /c set password=a tasklist & ipconfig",
            "cmd /c set <text>=<redacted> & ipconfig",
          ],
          ["a line after it", "set\npassword=a tasklist", "set<newline><text>=<redacted> tasklist"],
          ["a command after it", "set & password=a tasklist", "set & <text>=<redacted> tasklist"],
        ],
        (x) => x,
        short,
      ),
    ).toEqual([]);
  });
});

describe("aifilter_ac_001 (a secret's value): the name", () => {
  test("aifilter_ac_001 (a secret's value): a name with a verb is a secret's, but where it asks or does without", () => {
    const rows = (["reset", "change", "new"] as const).flatMap((verb): Row[] => [
      [`${verb}, a blank`, `whoami --${verb}-password tasklist`, "whoami <switch> <redacted>"],
      [`${verb}, a sign`, `whoami --${verb}-password=tasklist`, "whoami <switch>=<redacted>"],
      [`${verb}, a key`, `whoami ${verb}_password=tasklist`, "whoami <text>=<redacted>"],
    ]);
    for (const verb of ["no", "without", "ask", "prompt", "show", "require"])
      rows.push(
        [`${verb}, a blank`, `whoami --${verb}-password tasklist`, "whoami <switch> tasklist"],
        [`${verb}, a sign`, `whoami --${verb}-password=tasklist`, "whoami <switch>=<redacted>"],
        [`${verb}, a colon`, `whoami /${verb}-password:tasklist`, "whoami <switch>:<redacted>"],
        [`${verb}, a key`, `whoami ${verb}_password=tasklist`, "whoami <text>=<redacted>"],
      );
    expect(unlike(rows, (x) => x, short)).toEqual([]);
  });
});

describe("aifilter_ac_001 (a secret's value): its beginning", () => {
  test("aifilter_ac_001 (a secret's value): the names that keytool, redis and the clouds' tools give one", () => {
    const names = [
      "-storepass",
      "-keypass",
      "--requirepass",
      "--dbpass",
      "--secret_key",
      "--client-secret-value",
      "--secret-string",
      "--aws-secret-access-key",
    ];
    // A name with a low line is no switch by its form, and its value goes all the same.
    const said = (name: string) => (name.includes("_") ? "<text>" : "<switch>");
    expect(
      unlike(
        names.flatMap((name): Row[] => [
          [
            `${name}, a blank`,
            `whoami ${name} tasklist /all`,
            `whoami ${said(name)} <redacted> /all`,
          ],
          [
            `${name}, a sign`,
            `whoami ${name}=tasklist /all`,
            `whoami ${said(name)}=<redacted> /all`,
          ],
        ]),
        (x) => x,
        short,
      ),
    ).toEqual([]);
    // Words that end alike and are no secret's.
    expect(
      unlike(
        ["--bypass", "--compass", "--secretary"].map(
          (name): Row => [name, `whoami ${name} tasklist /all`, "whoami <switch> tasklist /all"],
        ),
      ),
    ).toEqual([]);
  });

  test("aifilter_ac_001 (a secret's value): the sign may be two, and what follows both is the value", () => {
    expect(
      unlike(
        [
          [
            "a colon and an equals sign",
            "whoami password := tasklist /all",
            "whoami <text> := <redacted> /all",
          ],
          [
            "an equals sign twice",
            "whoami --password == tasklist /all",
            "whoami --password == <redacted> /all",
          ],
          [
            "with no blank",
            "whoami --password==tasklist /all",
            "whoami --password==<redacted> /all",
          ],
          [
            "before a text",
            'whoami password := "tasklist ipconfig"',
            'whoami <text> := "<redacted>"',
          ],
        ],
        (x) => x,
        short,
      ),
    ).toEqual([]);
  });

  test("aifilter_ac_001 (a secret's value): in PowerShell it may stand on the line after the equals sign", () => {
    const TOKEN = "<text length=5-8 kind=letters entropy=low>";
    expect(
      unlike(
        [
          ["a text", "$pass =\n'tasklist'", `${SOME} =<newline>'<redacted>'`],
          [
            "after blanks",
            "$pass = \n  'tasklist'; ipconfig",
            `${SOME} = <newline> '<redacted>'; ipconfig`,
          ],
          ["a number", "$pin =\n482", `${SOME} =<newline><redacted>`],
          ["a command", "$pass =\ntasklist", `${SOME} =<newline>tasklist`],
          ["of an entry", "@{Token =\n'tasklist'}", `@{${TOKEN} =<newline>'<redacted>'}`],
          // Any other line break ends it, and after a program's own word the next line is another command.
          ["of a program's word", "whoami token=\ntasklist", `whoami ${TOKEN}=<newline>tasklist`],
          ["after a text", "$pass = 'x'\ntasklist", `${SOME} = '<redacted>'<newline>tasklist`],
        ],
        inPowerShell,
      ),
    ).toEqual([]);
    const ofAnother: Row[] = [
      ["another program's", "whoami password=\ntasklist", "whoami <text>=<newline>tasklist"],
    ];
    expect(unlike(ofAnother, (x) => x, short)).toEqual([]);
  });

  test("aifilter_ac_001 (a secret's value): of ConvertTo-SecureString it is the first argument that is no switch, or `-String`'s", () => {
    expect(
      unlike(
        [
          ["the first", "tasklist -AsPlainText -Force", "<redacted> -AsPlainText -Force"],
          ["after a switch", "-AsPlainText 'tasklist' -Force", "-AsPlainText '<redacted>' -Force"],
          ["after two", "-AsPlainText -Force tasklist", "-AsPlainText -Force <redacted>"],
          [
            "after one with its value",
            "-AsPlainText:$true 'tasklist'",
            "-AsPlainText:$true '<redacted>'",
          ],
          ["after a key", "-Key $matches 'tasklist'", "-Key $matches '<redacted>'"],
          ["after a key in a bracket", "-Key ($matches) tasklist", "-Key ($matches) <redacted>"],
          ["in two", "-Key (($matches)) tasklist", "-Key (($matches)) <redacted>"],
          ["in a row", "-Key @($matches) 'tasklist'", "-Key @($matches) '<redacted>'"],
          [
            "after another's value",
            "-ErrorAction Stop 'tasklist'",
            "-ErrorAction Stop '<redacted>'",
          ],
          [
            "by its name",
            "-AsPlainText -Force -String tasklist",
            "-AsPlainText -Force -String <redacted>",
          ],
          ["by a short form of it", "-str tasklist -Force", "<switch> <redacted> -Force"],
          ["what is run", "-AsPlainText (tasklist) -Force", "-AsPlainText (tasklist) -Force"],
          ["none", "-AsPlainText -Force; tasklist", "-AsPlainText -Force; tasklist"],
          [
            "none, and a line break",
            "-AsPlainText -Force\ntasklist",
            "-AsPlainText -Force<newline>tasklist",
          ],
        ],
        (x) => inPowerShell(`ConvertTo-SecureString ${x}`),
      ),
    ).toEqual([]);
  });
});

describe("aifilter_ac_001 (a secret's value): its quotes", () => {
  test("aifilter_ac_001 (a secret's value): a quote before the name holds the value too, after a blank as after a sign", () => {
    expect(
      unlike([
        [
          "after a blank",
          'whoami "--password tasklist ipconfig" /all',
          'whoami "--password <redacted>" /all',
        ],
        [
          "after an equals sign",
          'whoami "--password=tasklist ipconfig" /all',
          'whoami "--password=<redacted>" /all',
        ],
        [
          "in single quotes",
          "whoami '--password tasklist ipconfig' /all",
          "whoami '--password <redacted>' /all",
        ],
        [
          "in quotes inside others",
          String.raw`cmd /c "whoami \"--password tasklist ipconfig\" /all"`,
          String.raw`cmd /c "whoami \"--password <redacted>\" /all"`,
        ],
        [
          "up to an operator",
          'whoami "--password tasklist & ipconfig"',
          'whoami "--password <redacted> & ipconfig"',
        ],
        [
          "up to a line break",
          'whoami "--password tasklist\nipconfig"',
          'whoami "--password <redacted><newline>ipconfig"',
        ],
        [
          "past a text in the other quotes",
          "whoami \"--password 'a b' tasklist\" /all",
          'whoami "--password <redacted>" /all',
        ],
        [
          "past one in quotes that are escaped",
          String.raw`whoami "--password=\"a b\" tasklist" /all`,
          'whoami "--password=<redacted>" /all',
        ],
        ["a switch of the list", 'whoami "--password -nop"', 'whoami "--password -nop"'],
        [
          "nothing in it, and a word outside",
          'whoami "--password=" tasklist',
          'whoami "--password=" tasklist',
        ],
        [
          "the value outside",
          'whoami "--password="tasklist ipconfig',
          'whoami "--password="<redacted> ipconfig',
        ],
        [
          "what PowerShell runs",
          'powershell whoami "-Token (tasklist)"',
          'powershell whoami "<switch> (tasklist)"',
        ],
        [
          "what it does not, between single quotes",
          "powershell -c \"whoami '-Token (tasklist)'\"",
          "powershell -c \"whoami '<switch> <redacted>'\"",
        ],
        [
          "a script, and no argument",
          'powershell -c "ConvertTo-SecureString tasklist -AsPlainText"',
          'powershell -c "ConvertTo-SecureString <redacted> -AsPlainText"',
        ],
      ]),
    ).toEqual([]);
  });

  test("aifilter_ac_001 (a secret's value): a name in quotes of its own has its value outside them", () => {
    expect(
      unlike([
        [
          "after a blank",
          'whoami "--password" tasklist /all',
          'whoami "--password" <redacted> /all',
        ],
        [
          "in single quotes",
          "whoami '--password' tasklist /all",
          "whoami '--password' <redacted> /all",
        ],
        [
          "both in quotes",
          'whoami "--password" "tasklist ipconfig" /all',
          'whoami "--password" "<redacted>" /all',
        ],
        [
          "after a sign",
          'whoami "password": "tasklist ipconfig"',
          'whoami "<text length=5-8 kind=letters entropy=low>": "<redacted>"',
        ],
        [
          "in a row",
          "powershell -c \"Start-Process whoami -Args '--password','tasklist','/all'\"",
          "powershell -c \"Start-Process whoami -Args '--password','<redacted>','/all'\"",
        ],
        [
          "in a row with no quotes",
          'powershell -c "Start-Process whoami -Args --password,tasklist,/all"',
          'powershell -c "Start-Process whoami -Args --password,<redacted>,/all"',
        ],
        [
          "in a row with a blank",
          'whoami ["--password", "tasklist"]',
          'whoami ["--password", "<redacted>"]',
        ],
        ["a switch of the list", 'whoami "--password" -nop', 'whoami "--password" -nop'],
        [
          "an operator is no value",
          'whoami "--password" & tasklist',
          'whoami "--password" & tasklist',
        ],
        // It closes a line that a shell runs, and what follows is that shell's.
        [
          "a quote that is not the name's",
          'cmd /c "whoami --password" tasklist',
          'cmd /c "whoami --password" tasklist',
        ],
      ]),
    ).toEqual([]);
  });

  test("aifilter_ac_001 (a secret's value): a quote that is escaped, or written twice, does not close it", () => {
    expect(
      unlike([
        [
          "escaped",
          String.raw`whoami --password "a\"tasklist ipconfig" /all`,
          'whoami --password "<redacted>" /all',
        ],
        [
          "twice",
          'whoami --password "a""tasklist ipconfig" /all',
          'whoami --password "<redacted>" /all',
        ],
        [
          "twice, in single quotes",
          "whoami --password 'a''tasklist ipconfig' /all",
          "whoami --password '<redacted>' /all",
        ],
        [
          "after an equals sign",
          String.raw`whoami --password="a\"tasklist ipconfig" /all`,
          'whoami --password="<redacted>" /all',
        ],
        [
          "with the quote before the name",
          String.raw`whoami "--password=a\"tasklist ipconfig" /all`,
          'whoami "--password=<redacted>" /all',
        ],
        [
          "two backslashes are one, and it closes",
          String.raw`whoami --password "a\\" tasklist`,
          String.raw`whoami --password "<redacted>\\" tasklist`,
        ],
        [
          "inside others",
          String.raw`cmd /c "whoami --password \"a\\\"tasklist ipconfig\" /all"`,
          String.raw`cmd /c "whoami --password \"<redacted>\" /all"`,
        ],
        [
          "inside others, each written twice",
          'cmd /c "whoami --password ""tasklist ipconfig"" /all"',
          'cmd /c "whoami --password ""<redacted>"" /all"',
        ],
        [
          "up to an operator",
          String.raw`whoami --password "a\" & tasklist`,
          String.raw`whoami --password "<redacted>\" & tasklist`,
        ],
        [
          "up to a line break",
          'whoami --password "a""\ntasklist',
          'whoami --password "<redacted>""<newline>tasklist',
        ],
        [
          "a backslash before it, in a line of PowerShell's",
          String.raw`powershell -c "whoami --password \"a\\\" (tasklist)"`,
          String.raw`powershell -c "whoami --password \"<redacted>\\\" (tasklist)"`,
        ],
        ["nothing in them", 'whoami --password "" tasklist', 'whoami --password "" tasklist'],
        [
          "a blank first",
          'whoami --password " tasklist" /all',
          'whoami --password " <redacted>" /all',
        ],
      ]),
    ).toEqual([]);
    // In a text of PowerShell's own a backslash is a letter, and a backtick escapes.
    expect(
      unlike(
        [
          [
            "a backslash",
            String.raw`whoami --password "a\" (tasklist)`,
            String.raw`whoami --password "<redacted>\" (tasklist)`,
          ],
          [
            "a backslash, in single quotes",
            String.raw`whoami --password 'a\' (tasklist)`,
            String.raw`whoami --password '<redacted>\' (tasklist)`,
          ],
          [
            "a backtick",
            'whoami --password "a`"tasklist ipconfig" /all',
            'whoami --password "<redacted>" /all',
          ],
          [
            "a backtick, inside others",
            'cmd /c "whoami --password `"tasklist ipconfig`" /all"',
            'cmd /c "whoami --password "<redacted>" /all"',
          ],
          [
            "twice",
            'whoami --password "a""tasklist ipconfig" /all',
            'whoami --password "<redacted>" /all',
          ],
        ],
        (x) => x,
        script,
      ),
    ).toEqual([]);
  });
});

describe("aifilter_ac_001 (a secret's value): by another's rules", () => {
  // In both a word of the first row is a part of the secret, and one of the second is another argument or
  // what is run. None of the first may be said, and each of the second must be, as often as it stands.
  const SECRET = ["tasklist", "ipconfig", "hostname"];
  const OTHERS = ["whoami", "systeminfo", "Get-Date"];
  const count = (text: string, word: string): number =>
    text
      .replace(/<[a-z][^<>]*>/g, " ")
      .toLowerCase()
      .split(word.toLowerCase()).length - 1;
  const fault = (typed: string, read: (typed: string) => string): string | null => {
    const said = read(typed);
    if (SECRET.some((w) => says(said.replace(/<[a-z][^<>]*>/g, " "), w)))
      return "a word of it stays";
    return OTHERS.some((w) => count(said, w) !== count(typed, w)) ? "another is hidden" : null;
  };

  test("aifilter_ac_001 (a secret's value): in lines built by the quoting rules of C's runtime", () => {
    const int = random(20_261_227);
    const pick = <T>(of: readonly T[]): T => of[int(of.length)] as T;
    /** A text inside quotes: a quote is escaped, or twice, and the backslashes before one are doubled. */
    const inside = (text: string, quote: string): string =>
      text
        .replace(/(\\*)"/g, (_, before: string) => before + before + quote)
        .replace(/\\+$/, (last) => last + last);
    const faults: string[] = [];
    for (let k = 0; k < 4000; k += 1) {
      // Not `$(`, which is no value: bash runs it.
      let value = pick(["", "", "", "(", "[", "$", "@("]) + pick(SECRET);
      for (let n = int(3); n > 0; n -= 1)
        value += pick([..." \"'\\$()@,%+!#=:-.[]/", " "]) + pick(SECRET);
      const name = pick(["--password", "-Token", "/pwd", "--pin"]);
      const quote = pick(['\\"', '""']);
      const quoted = `"${inside(value, quote)}"`;
      const alone =
        value.includes(" ") || int(2) === 0 ? quoted : value.replace(/(\\*)"/g, '$1$1\\"');
      const between = pick([" ", "=", ":"]);
      const argument = pick([
        `${name}${between}${alone}`,
        `"${name}" ${alone}`,
        `"${name}${between}${inside(value, quote)}"`,
      ]);
      const rest = pick([
        "",
        " whoami",
        ' "systeminfo"',
        ' "whoami x" /all',
        " & whoami",
        ' "x" systeminfo',
      ]);
      const typed = `tool.exe ${pick(["", "whoami "])}${argument}${rest}`;
      // As it is, or as the argument of a shell, with its quotes escaped once more.
      const whole = int(3) === 0 ? `cmd /c "${inside(typed, '\\"')}"` : typed;
      const what = fault(whole, line);
      if (what !== null) faults.push(`line ${k}: ${what}`);
    }
    expect(faults.slice(0, 8)).toEqual([]);
  });

  test("aifilter_ac_001 (a secret's value): in scripts as PowerShell's own parser reads them", () => {
    // Windows PowerShell's parser said of each, on 2026-12-27, that every word of the first row is a text of
    // the value and that every one of the second is a command it runs, or stands after the value. What the
    // SPEC lets stay is not among them: a text in a table, in `$(...)`, in the blocks of an `if`, or that a
    // command or a member of a type takes.
    const scripts = fixture<string[]>("powershell-values.json");
    const faults = scripts.flatMap((typed, k) => {
      const what = fault(typed, script);
      return what === null ? [] : [`script ${k}: ${what}`];
    });
    expect(faults).toEqual([]);
    expect(scripts).toHaveLength(180);
  });
});
