import { describe, expect, test } from "vitest";
import type { AiEvent } from "../../src/filter/index.js";
import { readEvent } from "../../src/filter/index.js";
import {
  NotSentHere,
  ORG,
  actOf,
  connection,
  field,
  logon,
  random,
  shell,
  textOf,
  told,
  vectors,
} from "./support.js";

// SPEC-038, aifilter_ac_007: which events are the same act (§Data contracts §5). A pair of one act that is
// two costs a call to the vendor; a pair of two acts that is one hides an event behind another's rating.

type Pair = [name: string, a: AiEvent, b: AiEvent];

/** The names of the pairs that `holds` says no to. */
const pairs = (list: Pair[], holds: (a: AiEvent, b: AiEvent) => boolean): string[] =>
  list.flatMap(([name, a, b]) => {
    try {
      return holds(a, b) ? [] : [name];
    } catch (error) {
      return [`${name} (${told(error)})`];
    }
  });
const oneAct = (a: AiEvent, b: AiEvent): boolean => actOf(a) === actOf(b);
const twoActs = (a: AiEvent, b: AiEvent): boolean => actOf(a) !== actOf(b);
const isUnread = (error: unknown): boolean =>
  error instanceof NotSentHere && error.reason === "filter_failed";
const oneText = (a: AiEvent, b: AiEvent): boolean => textOf(a) === textOf(b);

/** A script that a line gives encoded, after this lead. */
const SCRIPT = (lead: string, script = "Get-Date"): AiEvent =>
  shell(`pwsh ${lead}enc ${Buffer.from(script, "utf16le").toString("base64")}`);
const image = (path: string): AiEvent => shell("", { image_file_name: path, process_name: "" });
/** What one person does on one computer: the names of the event's own are all that changes. */
const who = (user: string, computer: string, n: number, address: string): AiEvent => ({
  class_uid: 1007,
  activity_id: 1,
  computer,
  user_name: user,
  user_domain: `${user.toUpperCase()}DOM`,
  process_user_uid: `S-1-5-21-1-2-3-${n}`,
  image_file_name: `C:\\Users\\${user}\\Downloads\\${user}-notes.exe`,
  process_name: `${user}-notes.exe`,
  parent_image: `C:\\Users\\${user}\\Downloads\\qzparent.exe`,
  process_command_line: `tool.exe --out ${user}_x1 \\\\${computer}\\c$ /user:${user.toUpperCase()}DOM\\${user} ${address}`,
});

const SAME: Pair[] = [
  [
    "two users",
    who("qzalice", "WS-01", 1101, "203.0.113.9"),
    who("qzbartholomew", "WS-01", 1202, "203.0.113.9"),
  ],
  [
    "two computers",
    who("qzalice", "WS-01", 1101, "203.0.113.9"),
    who("qzalice", "LAPTOP-7", 1101, "203.0.113.9"),
  ],
  [
    "two public addresses in a line",
    who("qzalice", "WS-01", 1101, "203.0.113.9"),
    who("qzalice", "WS-01", 1101, "198.51.100.7"),
  ],
  [
    "two public addresses that answer",
    connection({ dst_ip: "203.0.113.9" }),
    connection({ dst_ip: "198.51.100.7" }),
  ],
  [
    "a public address of each form",
    connection({ dst_ip: "203.0.113.9" }),
    connection({ dst_ip: "2a00:1450::9" }),
  ],
  [
    "two private addresses that ask",
    connection({ src_ip: "10.0.0.5" }),
    connection({ src_ip: "192.168.7.9" }),
  ],
  [
    "two dynamic ports that ask",
    connection({ src_port: 51_515 }),
    connection({ src_port: 61_234 }),
  ],
  [
    "two low ports that ask and do not pass",
    connection({ src_port: 7391 }),
    connection({ src_port: 7392 }),
  ],
  [
    "two SIDs of a kind",
    shell("whoami", { process_user_uid: "S-1-5-21-1-2-3-1101" }),
    shell("whoami", { process_user_uid: "S-1-5-21-9-8-7-2202" }),
  ],
  [
    "two SIDs of a kind in a line",
    shell("tool.exe S-1-5-21-1-2-3-1101"),
    shell("tool.exe S-1-5-21-9-8-7-2202"),
  ],
  [
    "two accounts of a fixed number, which are no groups",
    shell("tool.exe S-1-5-21-1-2-3-500"),
    shell("tool.exe S-1-5-21-9-8-7-501"),
  ],
  [
    "two profiles the program runs from",
    image("C:\\Users\\qzalice\\Downloads\\qz.exe"),
    image("C:\\Users\\qzbravo\\Downloads\\qz.exe"),
  ],
  ["two accounts of a logon", logon({ user_name: "qzalice" }), logon({ user_name: "qzbravo" })],
  [
    "two workstations of a logon",
    logon({ src_hostname: "QZLAP-7" }),
    logon({ src_hostname: "QZDESK-81" }),
  ],
  [
    "two public addresses of a logon",
    logon({ src_ip: "198.51.100.7" }),
    logon({ src_ip: "203.0.113.9" }),
  ],
  ["two domains of a logon", logon({ user_domain: "QZONE" }), logon({ user_domain: "QZTWO" })],
  ["two computers of a logon", logon({ computer: "WS-01" }), logon({ computer: "WS-02" })],
];

/** Pairs that read the same once filtered, and are two acts. */
const SAME_TEXT: Pair[] = [
  [
    "two unknown programs",
    image("C:\\Windows\\Temp\\qzalpha.exe"),
    image("C:\\Windows\\Temp\\qzbravo.exe"),
  ],
  [
    "two unknown parents",
    shell("", { parent_image: "C:\\qzdir\\qzalpha.exe" }),
    shell("", { parent_image: "C:\\qzdir\\qzbravo.exe" }),
  ],
  [
    "two unknown names of a process",
    shell("", { process_name: "qzalpha.exe" }),
    shell("", { process_name: "qzbravo.exe" }),
  ],
  [
    "two unknown programs of a connection",
    connection({ image_file_name: "C:\\qzdir\\qzalpha.exe", process_name: "" }),
    connection({ image_file_name: "C:\\qzdir\\qzbravo.exe", process_name: "" }),
  ],
  ["two unknown domains", shell("curl https://qzalpha.xyz/a"), shell("curl https://qzbravo.xyz/a")],
  ["two unknown texts", shell("tool.exe qzalpha"), shell("tool.exe qzbravo")],
  [
    "two ports that answer and read unlisted",
    connection({ dst_port: 7391 }),
    connection({ dst_port: 7392 }),
  ],
  [
    "two dynamic ports that answer",
    connection({ dst_port: 50_123 }),
    connection({ dst_port: 50_124 }),
  ],
  [
    "another account named in the line",
    shell("net user qzalpha /delete"),
    shell("net user qzbravo /delete"),
  ],
  ["another account's domain", shell("runas /user:qzalpha\\qz"), shell("runas /user:qzbravo\\qz")],
  [
    "another computer named in the line",
    shell("dir \\\\qz-host-a\\q"),
    shell("dir \\\\qz-host-b\\q"),
  ],
  [
    "another person's mail",
    shell("tool.exe qzalpha@h.example"),
    shell("tool.exe qzbravo@h.example"),
  ],
  ["another drive", shell("type D:\\a.txt"), shell("type E:\\a.txt")],
  // A group that every Windows or every domain has names nobody, and which one it is changes what is done.
  [
    "two groups of Windows' own that have no name of their own here",
    shell("tool.exe S-1-5-32-568"),
    shell("tool.exe S-1-5-32-569"),
  ],
  [
    "one group of two domains",
    shell("tool.exe S-1-5-21-1-2-3-512"),
    shell("tool.exe S-1-5-21-9-8-7-512"),
  ],
  [
    "two groups of Windows' own in a logon",
    logon({ user_uid: "S-1-5-2" }),
    logon({ user_uid: "S-1-5-3" }),
  ],
  [
    "another profile named in the line",
    shell("type C:\\Users\\qzalpha\\a.txt"),
    shell("type C:\\Users\\qzbravo\\a.txt"),
  ],
  ["a switch of one letter in the two cases", shell("tool.exe -k"), shell("tool.exe -K")],
  ["a program's own switch in the two cases", shell("curl -X x"), shell("curl -x x")],
  [
    "two values of a secret",
    shell("tool.exe --password qzalpha"),
    shell("tool.exe --password qzbravo"),
  ],
  ["two numbers of four digits", shell("tool.exe 7391"), shell("tool.exe 7392")],
  [
    "two queries of an address",
    shell("curl https://h.example/a?b=1"),
    shell("curl https://h.example/a?b=2"),
  ],
  [
    "one letter of a base64 in the two cases",
    shell("tool.exe QUJDREVGR0hJSktMTU5P"),
    shell("tool.exe qUJDREVGR0hJSktMTU5P"),
  ],
  ["two placeholders somebody types", shell("tool.exe <user-1>"), shell("tool.exe <user-2>")],
  [
    "two logon types outside the schema",
    logon({ logon_type_id: 77 }),
    logon({ logon_type_id: 78 }),
  ],
  // What the filter writes as one, being the same path or key for Windows, was typed in two ways.
  [
    "a path of the network and the same behind the kernel's signs",
    shell("dir \\\\qz-host-a\\q"),
    shell("dir \\\\?\\UNC\\qz-host-a\\q"),
  ],
  [
    "two computers behind the kernel's signs",
    shell("dir \\\\?\\UNC\\qz-host-a\\q"),
    shell("dir \\\\?\\UNC\\qz-host-b\\q"),
  ],
  [
    "a volume of the kernel's and the same behind its root",
    shell("dir \\Device\\HarddiskVolume3\\q"),
    shell("dir \\\\?\\GLOBALROOT\\Device\\HarddiskVolume3\\q"),
  ],
  [
    "two volumes behind the kernel's root",
    shell("dir \\\\?\\GLOBALROOT\\Device\\HarddiskVolume3\\q"),
    shell("dir \\\\?\\GLOBALROOT\\Device\\HarddiskVolume4\\q"),
  ],
  [
    "two volumes by their numbers",
    shell("dir \\\\?\\Volume{0a1b2c3d-1111-2222-3333-444455556666}\\q"),
    shell("dir \\\\?\\Volume{0a1b2c3d-1111-2222-3333-444455556667}\\q"),
  ],
  [
    "two shadow copies of numbers the list lacks",
    shell("dir \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy12\\q"),
    shell("dir \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy13\\q"),
  ],
  [
    "a key with one separator or the other",
    shell("powershell HKCU:\\Software\\qz"),
    shell("powershell HKCU:/Software/qz"),
  ],
  [
    "a key with a separator after its colon and with none",
    shell("powershell HKCU:\\Software\\qz"),
    shell("powershell HKCU:Software\\qz"),
  ],
  [
    "two keys nobody knows, with slashes",
    shell("powershell HKCU:/Software/qzalpha"),
    shell("powershell HKCU:/Software/qzbravo"),
  ],
  [
    "two files after the sign",
    shell("curl -d @C:\\qzalpha\\a.csv https://h.example/"),
    shell("curl -d @C:\\qzbravo\\a.csv https://h.example/"),
  ],
  [
    "two profiles after the sign",
    shell("curl -d @C:\\Users\\qzalpha\\a.csv https://h.example/"),
    shell("curl -d @C:\\Users\\qzbravo\\a.csv https://h.example/"),
  ],
  [
    "two status codes the list lacks",
    logon({ status_code: "0xc0009991" }),
    logon({ status_code: "0xc0009992" }),
  ],
  [
    "two packages the list lacks",
    logon({ auth_protocol: "Qzalpha" }),
    logon({ auth_protocol: "Qzbravo" }),
  ],
];

/** Pairs that are two acts, whatever their texts say. */
const DIFFERENT: Pair[] = [
  [
    "a private and a public address",
    connection({ dst_ip: "10.0.0.9" }),
    connection({ dst_ip: "203.0.113.9" }),
  ],
  ["the same in a line", shell("ping 10.0.0.9"), shell("ping 203.0.113.9")],
  ["the same for a logon", logon({ src_ip: "10.0.0.9" }), logon({ src_ip: "203.0.113.9" })],
  [
    "the asking side's kind",
    connection({ src_ip: "10.0.0.5" }),
    connection({ src_ip: "127.0.0.1" }),
  ],
  ["two listed ports that answer", connection({ dst_port: 443 }), connection({ dst_port: 4444 })],
  [
    "a listed port that answers and one that is not",
    connection({ dst_port: 443 }),
    connection({ dst_port: 7391 }),
  ],
  [
    "two ports that ask and pass as themselves",
    connection({ src_port: 53 }),
    connection({ src_port: 88 }),
  ],
  [
    "a port that asks and passes, and one that does not",
    connection({ src_port: 53 }),
    connection({ src_port: 51_515 }),
  ],
  [
    "the two directions",
    connection({ net_direction: "inbound" }),
    connection({ net_direction: "outbound" }),
  ],
  ["the two protocols", connection({ net_protocol: "tcp" }), connection({ net_protocol: "udp" })],
  [
    "two protocols outside the schema",
    connection({ net_protocol: "qzalpha" }),
    connection({ net_protocol: "qzbravo" }),
  ],
  [
    "two directions outside the schema",
    connection({ net_direction: "qzalpha" }),
    connection({ net_direction: "qzbravo" }),
  ],
  [
    "two programs of a connection",
    connection(),
    connection({ image_file_name: "C:\\Windows\\System32\\cmd.exe", process_name: "cmd.exe" }),
  ],
  [
    "a connection's program that is not known",
    connection(),
    connection({ image_file_name: "", process_name: "" }),
  ],
  ["two kinds of user", shell("whoami", { process_user_uid: "S-1-5-18" }), shell("whoami")],
  [
    "two parents",
    shell("whoami"),
    shell("whoami", { parent_image: "C:\\Windows\\System32\\cmd.exe" }),
  ],
  ["a parent that is not known", shell("whoami"), shell("whoami", { parent_image: null })],
  [
    "a name the image does not have",
    shell("whoami"),
    shell("whoami", { process_name: "calc.exe" }),
  ],
  [
    "the first filter's mark",
    shell("whoami"),
    shell("whoami", { process_cmd_line_redacted: true }),
  ],
  ["mixed capitals and none", shell("powershell -nop"), shell("PoWeRsHeLl -nop")],
  ["a line and none", shell("whoami"), shell("")],
  ["two logon types", logon({ logon_type_id: 3 }), logon({ logon_type_id: 10 })],
  ["two outcomes", logon({ status_id: 1 }), logon({ status_id: 2 })],
  ["two status codes", logon({ status_code: "0xc000006d" }), logon({ status_code: "0xc000005e" })],
  [
    "two codes below them",
    logon({ status_detail: "0xc000006a" }),
    logon({ status_detail: "0xc0000064" }),
  ],
  ["two packages", logon({ auth_protocol: "NTLM" }), logon({ auth_protocol: "Kerberos" })],
  ["a workstation named and none", logon(), logon({ src_hostname: "" })],
  ["two kinds of account", logon(), logon({ user_uid: "S-1-5-18" })],
  [
    "a value in one field or in the next",
    logon({ status_code: "0xc000006a", status_detail: "" }),
    logon({ status_code: "", status_detail: "0xc000006a" }),
  ],
  ["a blank here or there", shell("tool.exe qza b"), shell("tool.exe qz ab")],
  [
    "a path with the kernel's signs and without",
    shell("dir C:\\Windows\\Temp"),
    shell("dir \\\\?\\C:\\Windows\\Temp"),
  ],
  ["a file with the sign and without", shell("curl -d @C:\\a.csv"), shell("curl -d C:\\a.csv")],
  ["a script after one hyphen and after two", SCRIPT("-"), SCRIPT("--")],
  ["two scripts after two hyphens", SCRIPT("--"), SCRIPT("--", "Get-Process")],
  ["two groups of Windows' own", shell("tool.exe S-1-5-32-544"), shell("tool.exe S-1-5-32-545")],
  [
    "two groups of Windows' own, after a star",
    shell("tool.exe *S-1-1-0"),
    shell("tool.exe *S-1-5-11"),
  ],
  [
    "two groups of a domain",
    shell("tool.exe S-1-5-21-1-2-3-512"),
    shell("tool.exe S-1-5-21-1-2-3-513"),
  ],
  ["the classes", shell(""), connection({ image_file_name: "C:\\Windows\\System32\\cmd.exe" })],
];

describe("aifilter_ac_007 (the act)", () => {
  test("aifilter_ac_007 (the act): who, on which computer, and which address or SID of a kind are left out", () => {
    expect(pairs(SAME, oneAct)).toEqual([]);
    // The two texts are one as well: what the act leaves out, the text did not say.
    expect(pairs(SAME, oneText)).toEqual([]);
  });

  test("aifilter_ac_007 (the act): two events that read the same are two acts when they are not", () => {
    expect(pairs(SAME_TEXT, twoActs)).toEqual([]);
    expect(pairs(SAME_TEXT, oneText)).toEqual([]);
    const port = field(
      textOf((SAME_TEXT.find(([n]) => n.includes("read unlisted")) as Pair)[1]),
      "destination_port",
    );
    expect(port).toBe("unlisted");
  });

  test("aifilter_ac_007 (the act): a value outside the schema's set reads `other`, and is not left out", () => {
    const said = (event: AiEvent, name: string) => field(textOf(event), name);
    expect(said(logon({ logon_type_id: 77 }), "logon_type")).toBe("other");
    expect(said(connection({ net_protocol: "qzalpha" }), "protocol")).toBe("other");
    expect(said(connection({ net_direction: "qzalpha" }), "direction")).toBe("other");
    // With no value there is nothing to say.
    expect(said(logon({ logon_type_id: null }), "logon_type")).toBe("");
    expect(said(connection({ net_protocol: "" }), "protocol")).toBe("");
  });

  test("aifilter_ac_007 (the act): each value that counts makes another act", () => {
    expect(pairs(DIFFERENT, twoActs)).toEqual([]);
  });

  test("aifilter_ac_007 (the act): seen and part_of_day change none, and the org does", () => {
    for (const event of [shell("whoami /all"), connection(), logon()]) {
      const acts = new Set<string>();
      const texts = new Set<string>();
      for (const seen of ["never", "here", "few", "many"] as const)
        for (const part_of_day of ["working-hours", "night", "weekend"] as const) {
          const r = readEvent(ORG, event);
          if (!r.sent) throw new NotSentHere(r.reason);
          const written = r.write({ seen, part_of_day });
          if (!written.sent) throw new NotSentHere(written.reason);
          acts.add(r.act);
          texts.add(written.text);
          // The key never leaves the reader.
          expect(written.text.includes(r.act)).toBe(false);
        }
      expect(acts.size).toBe(1);
      expect(texts.size).toBe(12);
      expect(/^[0-9a-f]{64}$/.test([...acts][0] as string)).toBe(true);
      expect(acts.has(actOf(event, "another-org"))).toBe(false);
    }
  });

  test("aifilter_ac_007 (the act): one letter or digit changed is another act, over the vectors", () => {
    // What §5 leaves out and a vector can hold: which address and which SID of a kind. The forms are found
    // here, by what they look like, and not by asking the filter.
    const LEFT_OUT = [
      /(?<![\w.-])(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){1,3}(?![\w-])/gi,
      /(?:\/\/|\\\\|@)(?:0x[0-9a-f]+|\d+)(?![\w.-])/gi,
      /[0-9a-f]*:[0-9a-f:.]*:[0-9a-f:.]*/gi,
      /S-1-[\d-]+/gi,
    ];
    const isLeftOut = (typed: string, i: number): boolean =>
      LEFT_OUT.some((re) =>
        [...typed.matchAll(re)].some((m) => i >= m.index && i < m.index + m[0].length),
      );
    const int = random(20_261_227);
    const LETTERS = "abcdefghijklmnopqrstuvwxyz";
    const merged: string[] = [];
    let tried = 0;
    let free = 0;
    let unread = 0;
    for (const [k, v] of vectors().entries())
      for (const typed of [v.line, v.expected]) {
        const act = actOf(shell(typed));
        for (let n = 0; n < 6; n += 1) {
          const i = int(typed.length);
          const c = typed[i] ?? "";
          if (!/[A-Za-z0-9]/.test(c)) continue;
          const other = /[0-9]/.test(c)
            ? String((Number(c) + 1 + int(9)) % 10)
            : (LETTERS[(LETTERS.indexOf(c.toLowerCase()) + 1 + int(25)) % 26] as string);
          const changed = typed.slice(0, i) + other + typed.slice(i + 1);
          if (isLeftOut(typed, i) || isLeftOut(changed, i)) {
            free += 1;
            continue;
          }
          tried += 1;
          try {
            if (actOf(shell(changed)) === act) merged.push(`vector ${k}, character ${i}`);
          } catch (error) {
            // A script that is no base64 any more gives no text, and so no act to stand behind.
            if (isUnread(error)) unread += 1;
            else merged.push(`vector ${k}, character ${i} (${told(error)})`);
          }
        }
      }
    expect(merged).toEqual([]);
    expect(tried).toBeGreaterThan(8000);
    expect(free).toBeLessThan(0.1 * tried);
    expect(unread).toBeLessThan(0.01 * tried);
  });

  test("aifilter_ac_007 (the act): one word or another at a blank of a vector is another act", () => {
    // Two programs of the list, and two words that nobody knows.
    const merged: string[] = [];
    let tried = 0;
    for (const [k, { line: typed }] of vectors().entries()) {
      const blanks = [...typed.matchAll(/ /g)].map((m) => m.index);
      // The first and the last of each vector: every blank takes some thirty seconds more.
      for (const at of blanks.filter((_, n) => n === 0 || n === blanks.length - 1)) {
        const act = (word: string): string =>
          actOf(shell(`${typed.slice(0, at)} ${word} ${typed.slice(at + 1)}`));
        tried += 1;
        try {
          if (act("systeminfo") === act("tasklist")) merged.push(`vector ${k}, two of the list`);
          if (act("qzalpha") === act("qzbravo")) merged.push(`vector ${k}, two of nobody`);
        } catch (error) {
          if (!isUnread(error)) merged.push(`vector ${k} (${told(error)})`);
        }
      }
    }
    expect(merged).toEqual([]);
    expect(tried).toBeGreaterThan(1500);
  });
});
