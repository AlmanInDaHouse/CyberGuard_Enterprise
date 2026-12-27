import { expect, test } from "vitest";
import type { AiEvent } from "../../src/filter/index.js";
import { COMPANIES, PEOPLE } from "./people.js";
import { PLACEHOLDER, connection, launch, logon, shell, textOf, told } from "./support.js";

// SPEC-038, aifilter_ac_005: names of people and of companies, each in every place, and none leaves: not
// whole, not one of its words, and not by what a placeholder says it resembles.

/** The eleven places of a line, with the name as somebody would write it there. */
const PLACES: Record<string, (words: string[]) => string> = {
  "an argument": (w) => `tool.exe ${w.join(" ")}`,
  "the first word": (w) => `${w.join("")} go & ${w.at(-1)} go`,
  "a folder": (w) => `C:\\data\\${w.join("")}\\${w.at(-1)}\\q.exe`,
  "a file": (w) => `C:\\data\\${w.at(-1)}.docx "C:\\data\\${w.join(" ")}.docx"`,
  "a program": (w) => `C:\\data\\${w.join("-")}.exe & C:\\data\\${w.at(-1)}.exe`,
  "a share": (w) => `dir \\\\srv\\${w.join("")}\\q & dir \\\\${w[0]}\\q`,
  "a computer inside": (w) => `ping ${w.at(-1)}.local & ping ${w.join("-")}.corp`,
  "an address": (w) =>
    `curl https://www.${w.at(-1)}.es/${w[0]} & curl https://${w.join("")}.com/ -d ${w.join(".")}@h.example`,
  "a value in PowerShell": (w) => `powershell -c "Get-ADUser -Identity ${w.join(".")}"`,
  "a member and a variable": (w) => `powershell -c "$a.${w.at(-1)}; $${w[0]}"`,
  "in one case or the other": (w) =>
    `tool.exe ${w.join(" ").toLowerCase()} ${w.join(" ").toUpperCase()}`,
};

/** The other places of an event: its own fields. */
const FIELDS: Record<string, (words: string[]) => AiEvent> = {
  "the profile the program runs from": (w) =>
    shell("", {
      image_file_name: `C:\\Users\\${w.join(" ")}\\AppData\\Local\\Temp\\${w.at(-1)}.exe`,
      process_name: `${w.at(-1)}.exe`,
    }),
  "the parent's path": (w) =>
    shell("", { parent_image: `C:\\Users\\${w.join(".")}\\Downloads\\${w[0]}-${w.at(-1)}.exe` }),
  "the process's name": (w) => shell("", { process_name: `${w.join(" ")}.exe` }),
  "the computer": (w) => shell(`ping ${w.join("-")}`, { computer: `${w.join("-")}.${w[0]}.local` }),
  "the user of a line": (w) => shell(`tool.exe ${w.join(".")}`, { user_name: w.join(".") }),
  "a logon's account, domain and workstation": (w) =>
    logon({ user_name: w.join("."), user_domain: w.at(-1), src_hostname: `${w.join("-")}-PC` }),
  "a logon's codes and package": (w) =>
    logon({ status_code: w.at(-1), status_detail: w.join(" "), auth_protocol: w[0] }),
  "a connection's program": (w) =>
    connection({ image_file_name: `C:\\Program Files\\${w.join(" ")}\\${w.at(-1)}.exe` }),
};

function leaving(
  names: string[][],
  events: Record<string, (words: string[]) => AiEvent>,
): string[] {
  const found: string[] = [];
  for (const [k, words] of names.entries())
    for (const [place, make] of Object.entries(events)) {
      try {
        const text = textOf(make(words));
        const left = text.replace(PLACEHOLDER, " ").toLowerCase();
        // The names are of nobody, but a failure says their number and not the text.
        if (words.some((w) => left.includes(w.toLowerCase()))) found.push(`${k}: ${place}`);
        if (/ (?:looks-)?like=/.test(text)) found.push(`${k}: ${place}, by what it resembles`);
      } catch (error) {
        found.push(`${k}: ${place} (${told(error)})`);
      }
    }
  return found;
}

const inLines = Object.fromEntries(
  Object.entries(PLACES).map(([place, make]) => [place, (w: string[]) => launch(make(w))]),
);

test("aifilter_ac_005 (people and companies): 315 people's names in eleven places, and none leaves", () => {
  expect(new Set(PEOPLE.map((p) => p.join(" "))).size).toBe(315);
  expect(Object.keys(PLACES)).toHaveLength(11);
  expect(leaving(PEOPLE, inLines)).toEqual([]);
});

test("aifilter_ac_005 (people and companies): the same names in an event's own fields", () => {
  expect(leaving(PEOPLE, FIELDS)).toEqual([]);
});

test("aifilter_ac_005 (people and companies): companies invented for the test, and none leaves", () => {
  const companies = COMPANIES.map((c) => c.split(" "));
  expect(leaving(companies, inLines)).toEqual([]);
  expect(leaving(companies, FIELDS)).toEqual([]);
});
