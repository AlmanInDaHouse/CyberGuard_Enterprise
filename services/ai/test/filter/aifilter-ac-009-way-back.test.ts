import { expect, test } from "vitest";
import type { MapEntry } from "../../src/filter/index.js";
import {
  type Vector,
  connection,
  logon,
  misnumbered,
  sent,
  shell,
  told,
  vectors,
} from "./support.js";

// SPEC-038, aifilter_ac_009: the map's entries and the text's placeholders, one by one and in order (§4).

/** §3's placeholders, and the known roots that a path is written with. */
const IN_TEXT = /<[a-z][^<>]*>|%(?:WINDIR|PROGRAMFILES|PROGRAMDATA|PROFILE|TEMP|PUBLIC|VOLUME)%/g;

interface Placed {
  field: string;
  placeholder: string;
}
const placed = (text: string): Placed[] =>
  text.split("\n").flatMap((l) => {
    const at = l.indexOf(": ");
    return (l.slice(at + 2).match(IN_TEXT) ?? []).map((placeholder) => ({
      field: l.slice(0, at),
      placeholder,
    }));
  });

/** What does not match between a text and its map, in words that quote neither. */
function mismatch(text: string, map: MapEntry[]): string | null {
  const wanted = placed(text);
  if (wanted.length !== map.length)
    return `${wanted.length} placeholders and ${map.length} entries`;
  const k = wanted.findIndex(
    (w, i) => w.placeholder !== map[i]?.placeholder || w.field !== map[i]?.field,
  );
  if (k >= 0) return `the entry ${k}, of ${wanted[k]?.field}`;
  if (map.some((m) => typeof m.original !== "string" || m.original === ""))
    return "an entry with no original";
  // A number that comes again stands for the same thing, whatever the case it was typed in.
  const things = new Map<string, string>();
  for (const m of map) {
    const n = /^<[a-z]+-[0-9]+/.exec(m.placeholder)?.[0];
    if (n === undefined) continue;
    const thing = m.original.toLowerCase();
    if ((things.get(n) ?? thing) !== thing) return `two things for a number of ${m.field}`;
    things.set(n, thing);
  }
  const wrong = misnumbered(text);
  return wrong === null ? null : `the numbers of ${wrong}`;
}

/** The text with each placeholder replaced in order by its original: the way back. */
function back(text: string, map: MapEntry[]): string {
  let k = 0;
  return text.replace(IN_TEXT, () => map[k++]?.original ?? "");
}

test("aifilter_ac_009 (the way back): over the vectors, each placeholder has its entry, in order", () => {
  const faults: string[] = [];
  let entries = 0;
  const list: Vector[] = vectors();
  for (const [k, v] of list.entries())
    for (const [what, typed] of [
      ["as typed", v.line],
      ["as the first filter leaves it", v.expected],
    ] as const) {
      try {
        const { text, map } = sent(shell(typed));
        entries += map.length;
        const why = mismatch(text, map);
        if (why !== null) faults.push(`vector ${k}, ${what}: ${why}`);
      } catch (error) {
        // A vector that gives no text has no way back; aifilter_ac_004 asks that each gives one.
        if (told(error) === "Error" || !told(error).startsWith("not sent"))
          faults.push(`vector ${k}, ${what}: ${told(error)}`);
      }
    }
  expect(faults).toEqual([]);
  expect(entries).toBeGreaterThan(5000);
});

test("aifilter_ac_009 (the way back): an event of each class, with a name in every field", () => {
  const script = Buffer.from("Get-Content C:\\Users\\qzperson\\qzlist.txt", "utf16le");
  const events = {
    process: shell(
      `tool.exe D:\\qzfolder\\qzfile.txt & powershell -enc ${script.toString("base64")}`,
      {
        image_file_name: "C:\\Users\\qzperson\\qzdir\\qzprog.exe",
        process_name: "qzother.exe",
        parent_image: "C:\\Program Files\\qzvendor\\qzparent.exe",
        user_name: "qzperson",
      },
    ),
    network: connection({ image_file_name: "C:\\Users\\qzperson\\qzprog.exe", process_name: "" }),
    logon: logon({ status_code: "0x7", auth_protocol: "Qzpackage" }),
  };
  for (const [name, event] of Object.entries(events)) {
    const { text, map } = sent(event);
    expect(mismatch(text, map), name).toBeNull();
    expect(new Set(map.map((m) => m.field)).size, name).toBeGreaterThan(3);
  }
});

test("aifilter_ac_009 (the way back): each replaced in order gives the line that was typed", () => {
  // Lines whose words the list spells as they are typed: what the text changes besides, it does not undo.
  const LINES: [string, string][] = [
    ["accounts and a secret", "net user qzfirst Hunter2 /add & net user qzsecond Hunter3 /add"],
    ["a mail and an address", "tool.exe -to qzfirst@h.example & curl http://10.0.0.7/qz"],
    ["one name twice and another", "qzone.exe & qztwo.exe & qzone.exe"],
    ["two drives", "tool.exe D:\\qz.txt & tool.exe E:\\qz.txt"],
    ["an address with all its parts", "curl https://qzbob:qzpw@h.example/qz/x.ps1?qz=1"],
  ];
  for (const [name, typed] of LINES) {
    const { text, map } = sent(shell(typed));
    const at = text.split("\n").find((l) => l.startsWith("command_line: ")) ?? "";
    const own = map.filter((m) => m.field === "command_line");
    expect(back(at, own) === `command_line: ${typed}`, name).toBe(true);
    expect(own.length, name).toBeGreaterThan(1);
  }
});
