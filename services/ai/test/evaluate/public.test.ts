import { isIP } from "node:net";
import { describe, expect, test } from "vitest";
import { decodedIn } from "../../evaluate/decoded.js";
import { DOCUMENTATION, type Form, loadAttacks, tellsOfTest } from "../../evaluate/forms.js";
import { asRead } from "../../evaluate/pick.js";
import { addressKind } from "../../src/filter/addresses.js";
import { filterEvent } from "../../src/filter/index.js";

// triage_ac_024, the exam's committed file in a public repository (SPEC-039 Amendment 2026-12-29, point 2;
// evaluate/events/NOTICE.md): nobody's name, address or secret, on what can be told of it without the
// recordings. It looks with its own words and not with those of written.ts. A failure is a count and nothing
// else: whoever tunes reads it, and may read nothing of the exam.

/**
 * What stands in base64 anywhere in a line, wherever it begins. Base64 is read in groups of four, so from one of
 * the first four places every group falls right, whatever stands before it: what is looked for is the
 * stretches of text among what those four give, of one byte a character or of two.
 */
function inBase64(line: string): string[] {
  return [...line.matchAll(/[A-Za-z0-9+/_-]{8,}/g)].flatMap(([run]) =>
    [0, 1, 2, 3].flatMap((first) => {
      const bytes = Buffer.from(run.slice(first), "base64").toString("latin1");
      const wide = [...bytes.matchAll(/(?:[\x20-\x7e\t\r\n]\0){4,}/g)];
      const narrow = [...bytes.matchAll(/[\x20-\x7e\t\r\n]{12,}/g)];
      return [...wide, ...narrow].map(([text]) => text.replaceAll("\0", ""));
    }),
  );
}

/** Every text of the file: the members of each event, and what its lines hold in base64. */
const textsOf = (forms: readonly Form[]): string[] =>
  forms.flatMap((f) =>
    f.events.flatMap((e) => [
      ...Object.values(e).filter((value) => typeof value === "string"),
      ...(e.class === "process" ? [...decodedIn(e.line, e.image), ...inBase64(e.line)] : []),
    ]),
  );

const SECRETS: Readonly<Record<string, RegExp>> = {
  "a user and a password in an address":
    /\b[a-z][a-z0-9+.-]*:\/\/[^\s/@:]+:(?!<redacted>)[^\s/@]+@/i,
  "a private key": /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
  "a key of a cloud or of a service":
    /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{30,}|\bxox[abprs]-[A-Za-z0-9-]{10,}|\bsk-[A-Za-z0-9_-]{20,}|\bAIza[0-9A-Za-z_-]{30,}|\bglpat-[A-Za-z0-9_-]{15,}/,
  "a token": /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\./,
  // Two colons name a part of a tool, and an operator after an account ends its command.
  "a word for a secret with its value":
    /(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|credential)s?["']?\s*(?:=|:(?!:))\s*["']?(?!<redacted>)[^\s"',;]{3,}/i,
  "a switch that takes a password":
    /(?:^|\s)(?:-{1,2}|\/)(?:p|pw|pwd|pass|password|rp|sp|passwd)(?:[:= ]\s*)["']?(?!<redacted>)[^\s"'-]{3,}/i,
  "an account with its password":
    /\bnet1?(?:\.exe)?\s+user\s+(?:\/\S+\s+)*(?!\/)[^\s;|&]+[ \t]+(?:\/\S+\s+)*(?![/;|&]|[\\"']*<redacted>)\S+/i,
  "a password as PowerShell takes it":
    /ConvertTo-SecureString|-AsPlainText|System\.Net\.NetworkCredential/i,
  "the SID of a computer or a domain": /\bS-1-5-21-\d+-\d+-\d+/,
};

/** Where an account stands: the folder of a profile, a switch, `net user`, an e-mail and a public code host. */
const ACCOUNTS: readonly RegExp[] = [
  /[\\/](?:users|documents and settings)[\\/]+([^\\/"'<>|:*?\s]{1,64})/gi,
  /(?<![\w/-])(?:--?|\/)(?:user|username|ru)(?:[:=]|\s)\s*\\?["']?(?:(?:NT )?[\w.-]+\\)?([\w.~-]{1,64})/gi,
  /\bnet1?(?:\.exe)?["']?\s+user\s+(?:\/\S+\s+)*\\?["']?([\w.~-]{1,64})/gi,
  /([\w.+-]{1,64})@[A-Za-z0-9-]+\.[A-Za-z0-9.-]*[A-Za-z]/g,
  /\bgit(?:hub|hubusercontent|lab)\.com[/:](?:repos\/)?([\w.-]+)\/[\w.-]/gi,
];
const ROLES =
  /^(?:adm|admin\d*|admini~\d|administra(?:tor|dor)(?:\.[\w-]+)?|public|all|default\w*|guest|system|service|users?\d*|local|network|root|svc|student|analyst|vagrant|ansible|krbtgt|owner|operator)$/i;
/** As the tool makes a name: a consonant and a vowel by turns in each run of letters. */
const isInvented = (name: string): boolean =>
  (name.match(/[a-z]+/gi) ?? []).every((x) =>
    /^(?:[bcdfghjklmnprstvz][aeiou])*[bcdfghjklmnprstvz]?$/i.test(x),
  );
const isNobodys = (name: string): boolean =>
  /[%$<]/.test(name) || !/[a-z]/i.test(name) || ROLES.test(name) || tellsOfTest(name);

describe("triage_ac_024 (the exam's committed file, in a public repository)", () => {
  const { attacks, beyond } = loadAttacks("exam");
  const forms = [...attacks, ...beyond];
  const texts = textsOf(forms);
  const having = (is: (text: string) => boolean): number => texts.filter(is).length;

  test("triage_ac_024: what this looks at in base64 is found after any sign, and of either kind", () => {
    const script = "Get-ChildItem C:\\Users\\torvenik";
    for (const before of ["", "data=", "http://h/", "-x:", "a/b-c_", "'"])
      for (const encoding of ["utf16le", "utf8"] as const) {
        const line = `tool ${before}${Buffer.from(script, encoding).toString("base64")}`;
        expect(
          inBase64(line).some((text) => text.includes("torvenik")),
          before,
        ).toBe(true);
      }
  });

  test("triage_ac_024: it has no public address but the documentation's", () => {
    const isAnybodys = (text: string): boolean => {
      const four = [...text.matchAll(/(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)/g)];
      const six = [...text.matchAll(/(?<![\w:.])[0-9a-f:]{4,39}(?![\w:.])/gi)];
      return [...four, ...six].some(
        ([ip]) => isIP(ip) !== 0 && addressKind(ip) === "public" && !DOCUMENTATION.test(ip),
      );
    };
    expect(texts.length).toBeGreaterThan(500);
    expect(having(isAnybodys)).toBe(0);
  });

  test.each(Object.entries(SECRETS))("triage_ac_024: it has no %s", (_, secret) => {
    expect(having((text) => secret.test(text))).toBe(0);
  });

  test("triage_ac_024: each account and each profile that it shows is a role's, a test's or an invented one", () => {
    const shown = texts.flatMap((text) =>
      ACCOUNTS.flatMap((re) => [...text.matchAll(re)].map((m) => m[1] as string)),
    );
    for (const f of forms)
      for (const [main, e] of f.events.entries()) {
        if (e.class === "logon") shown.push(e.account);
        const said = filterEvent(asRead({ ...f, main }), { seen: "never", part_of_day: "night" });
        if (said.sent)
          for (const { placeholder, original } of said.map)
            if (/^<user-\d+>$/.test(placeholder))
              shown.push(original.slice(original.lastIndexOf("\\") + 1));
      }
    expect(shown.length).toBeGreaterThan(20);
    expect(shown.filter((name) => !isNobodys(name) && !isInvented(name)).length).toBe(0);
  });
});
