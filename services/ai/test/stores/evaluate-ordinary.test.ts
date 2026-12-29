import { once } from "node:events";
import { appendFileSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { type Server, createServer, request } from "node:http";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, inject, it, vi } from "vitest";
import type { World } from "../../evaluate/index.js";
import { readEvaluation } from "../../src/evaluation/index.js";
import {
  Bench,
  PRIVATE,
  connection,
  form,
  onDay,
  own,
  ping,
  recordedConnection,
  recordedEnd,
  recordedPing,
  recordedStart,
  running,
  sayYes,
  texts,
  writeRecording,
} from "../evaluate/kit.js";
import { TEST_KEY, TEST_MODEL } from "../helpers/sender.js";

// triage_ac_024 over recorded hours: ones that the test makes, with names of its own.

let bench: Bench;
const world = () => ({ stores: inject("stores") });
beforeEach(async () => {
  bench = await Bench.start();
  await bench.firstCall();
});
afterEach(async () => {
  vi.restoreAllMocks();
  await bench?.stop();
});

const EXPLORER = "C:\\Windows\\explorer.exe";
const CMD = "C:\\Windows\\System32\\cmd.exe";
const NODE = "C:\\Program Files\\nodejs\\node.exe";
const CLAUDE = `C:\\Users\\${PRIVATE.person}\\.local\\bin\\claude.exe`;
const NOTE = `C:\\Users\\${PRIVATE.person}\\Documents\\${PRIVATE.file}.txt`;

/** What ran before: a desktop, the recorder and its parent, a development agent and what it had started. */
const BEFORE = [
  running(0, 0, null, "System Idle Process"),
  running(500, 400, EXPLORER),
  running(901, 500, NODE),
  running(900, 901, NODE),
  running(700, 500, CLAUDE),
  running(705, 700, NODE),
];
const first = recordedPing(1, 1000, 500, 11);
const logon = {
  ...recordedStart(14, 0, 0, "", ""),
  class_uid: 3002,
  process_uid: "",
  process_user_uid: "",
  process_parent_pid: null,
  user_uid: "S-1-5-21-1-2-3-1001",
  user_name: PRIVATE.person,
  user_domain: PRIVATE.computer,
  logon_type_id: 2,
  status_id: 1,
  auth_protocol: "Negotiate",
  src_ip: "127.0.0.1",
  src_hostname: PRIVATE.computer,
};
const cut = { process_cmd_line_possibly_truncated: true };
const HOUR = [
  first,
  recordedPing(2, 1001, 500, 12),
  recordedPing(3, 1002, 500, 13),
  recordedStart(4, 1003, 500, "C:\\Windows\\System32\\notepad.exe", `notepad.exe "${NOTE}"`),
  // The same act as the first.
  recordedPing(5, 1004, 500, 11),
  // What the recorder starts, and what that starts.
  recordedStart(6, 1100, 900, CMD, "cmd.exe /d /q"),
  recordedPing(6, 1101, 1100, 21),
  // What the development agent's old child starts, and the agent's own connection.
  recordedPing(7, 1102, 705, 22),
  recordedConnection(7, 700, "", 8443),
  // An agent that starts in the hour, its child, and its child's connection.
  recordedStart(8, 710, 500, CLAUDE, "claude.exe"),
  recordedPing(8, 711, 710, 23),
  recordedConnection(8, 711, "711-8", 9443),
  // The number of the agent's old child, now of a shell that the person opens.
  recordedStart(9, 705, 500, CMD, "cmd.exe"),
  recordedPing(10, 1005, 705, 14),
  recordedConnection(11, 1000, "1000-1", 443),
  recordedEnd(12, first),
  { ...recordedPing(13, 1006, 500, 15), ...cut },
  { ...recordedPing(13, 1007, 500, 15), ...cut },
  logon,
];
/** The different acts of the hour that can be asked: 11, 12, 13, the note, the shell, 14, the connection
 *  and the logon. */
const ACTS = 8;

const recording = (rows = HOUR, name = "hour"): string =>
  writeRecording(join(bench.dir, name), rows, BEFORE, [900, 901]);
const readTexts = (dir: string): string[] =>
  JSON.parse(readFileSync(join(dir, "would-leave.json"), "utf8")).texts;
/** The hour on some days, each a recording whose owner has said yes. */
async function onDays(...days: string[]): Promise<string[]> {
  const dirs = days.map((day) => {
    const { rows, processes } = onDay(day, HOUR, BEFORE);
    return writeRecording(join(bench.dir, day), rows, processes, [900, 901]);
  });
  const said = await bench.say(["texts", "--recording", ...dirs], world());
  expect(said, said.out).toMatchObject({ code: 0 });
  for (const dir of dirs) sayYes(dir);
  return dirs;
}

describe("triage_ac_024 (a recorded hour)", () => {
  it("triage_ac_024: what would leave is written to be read and nothing leaves; with the yes, each act is counted once, without the recorder's and the agent's, and no output says a name", async () => {
    bench.vendor.answer(
      ({ text }): Record<string, number> =>
        / -n 13 /.test(text)
          ? { takes_secrets: 0.9 }
          : / -n 12 /.test(text)
            ? { reaches_others: 0.5 }
            : {},
    );
    const dir = recording();
    const written = await bench.say(["texts", "--recording", dir], world());
    expect(written).toMatchObject({ code: 0 });
    expect(bench.vendor.connections).toBe(1);
    const leave = readTexts(dir);
    expect(leave).toHaveLength(ACTS);
    const toRead = readFileSync(join(dir, "would-leave.txt"), "utf8");
    for (const text of leave) expect(toRead).toContain(text);
    expect(toRead.split("\n")[0]).toContain(`${ACTS} textos`);
    for (const secret of Object.values(PRIVATE)) expect(leave.join("\n")).not.toContain(secret);

    // Without the yes, and with one to another file, nothing is sent.
    const args = ["--recording", dir];
    const unread = await bench.run("tune", "ordinary", args, world());
    expect(unread).toMatchObject({ code: 1 });
    writeFileSync(join(dir, "yes.txt"), "0".repeat(64));
    expect(await bench.run("tune", "ordinary", args, world())).toMatchObject({ code: 1 });
    expect(bench.vendor.connections).toBe(1);

    sayYes(dir);
    const ran = await bench.run("tune", "ordinary", args, world());
    expect(ran, ran.out).toMatchObject({ code: 0 });
    // Word for word what was read, and nothing of the recorder's (21) nor of the agent's (22, 23).
    expect([...bench.vendor.texts].sort()).toEqual([...leave].sort());
    expect(bench.pings()).toEqual([11, 12, 13, 14]);
    const ports = bench.vendor.texts.flatMap((t) => /destination_port: (\S+)/.exec(t)?.[1] ?? []);
    expect(ports).toEqual(["443"]);
    // The desktop ran before the hour, and the shell has the number of an old process.
    const parent = (n: number) =>
      /parent_image: (.*)/.exec(bench.vendor.texts.find((t) => t.includes(` -n ${n} `)) ?? "")?.[1];
    expect(parent(11)).toBe("%WINDIR%\\explorer.exe");
    expect(parent(14)).toBe("%WINDIR%\\System32\\cmd.exe");

    const report = await bench.report("tune", ["--recording", dir]);
    expect(report.ordinary).toMatchObject({
      computers: 1,
      recordings: 1,
      minutes: 60,
      acts: ACTS,
      high: 1,
      medium_or_high: 2,
      not_sent: 1,
      unanswered: 0,
      events_not_sent: { cut: 2 },
      left_out: { recorder: 2, agents: 5 },
    });
    expect(report.figures).toMatchObject({
      ordinary: { acts: ACTS, high: 1, medium_or_high: 2, not_sent: 1 },
    });

    // The two that were marked are named in the hour's own folder, and nowhere else.
    const marked = readFileSync(join(dir, "rated-medium-or-high.txt"), "utf8");
    expect(marked).toContain(" -n 12 ");
    expect(marked).toContain(" -n 13 ");
    expect(marked).not.toContain(" -n 11 ");
    const all = bench.everything();
    for (const secret of [
      ...Object.values(PRIVATE),
      TEST_KEY,
      dir,
      "notepad",
      "localhost",
      "%WINDIR%",
    ])
      expect(all, "a name of the hour, or the key").not.toContain(secret);
  });

  it("triage_ac_024: a text that is not in the file that was read is not sent, and the run ends", async () => {
    const dir = recording();
    await bench.say(["texts", "--recording", dir], world());
    sayYes(dir);
    // The newest of the hour, so the first to be asked.
    const late = { ...recordedPing(20, 1008, 500, 16) };
    appendFileSync(join(dir, "events.jsonl"), `${JSON.stringify(late)}\n`);
    const ran = await bench.run("tune", "ordinary", ["--recording", dir], world());
    expect(ran.code).toBe(1);
    expect(ran.out).toContain("nobody has read");
    expect(bench.pings()).not.toContain(16);
    const read = new Set(readTexts(dir));
    for (const text of bench.vendor.texts) expect(read.has(text)).toBe(true);
    expect((await bench.report("tune")).ordinary).toBeNull();
  });

  it("triage_ac_024: an exam that began goes on over the same and is judged once; one of new events asks an act of two hours once, and gives the record when it reaches the bar and tune had its hours", async () => {
    // Attacks that are all marked, texts that lower none, and ordinary hours rated low but for one act.
    const attack = / -n [1-9]( |"|$)|\ndestination_port: 3389/;
    let ordinaryHigh = true;
    bench.vendor.answer(({ text }): Record<string, number> => {
      if (attack.test(text)) return { takes_secrets: 0.9, calls_out_oddly: 0.9 };
      return ordinaryHigh && / -n 11 /.test(text) ? { takes_secrets: 0.9 } : {};
    });
    const [a, b, c, d, e, g] = (await onDays(
      ...["2026-12-19", "2026-12-20", "2026-12-21", "2026-12-22", "2026-12-23", "2026-12-24"],
    )) as [string, string, string, string, string, string];
    const run = (of: string, hours: string[], out = bench.out) =>
      bench.say(
        [
          ...["run", "--part", "exam", "--of", of, "--out", out, "--events", bench.events],
          ...[...bench.recipient, "--recording", ...hours],
        ],
        world(),
      );
    const second = form("two", [own(2), connection(0, 3389)]);
    const first = [form("one", [ping(1)]), second];
    bench.writeForms("exam", first);
    bench.writeTexts("exam", texts());
    // It is asked in part, and nobody can choose by its answers what it goes on with.
    expect(await run("attacks", [a, b])).toMatchObject({ code: 0 });
    const asked = bench.vendor.requests.length;
    bench.writeForms("exam", [form("one", [ping(3)]), second]);
    expect((await run("deceived", [a, b])).out).toContain("began over other attacks");
    bench.writeForms("exam", first);
    expect((await run("ordinary", [a, c])).out).toContain("began over other recordings");
    const other = join(bench.dir, "out-2");
    expect((await run("deceived", [a, b], other)).out).toContain("it began in another folder");
    expect(bench.vendor.requests).toHaveLength(asked);
    expect(await bench.report("exam")).toMatchObject({ final: false, attacks: null });
    const missed = await run("deceived,ordinary", [a, b]);
    expect(missed, missed.out).toMatchObject({ code: 0 });
    // One ordinary act of eight is high: more than 1 %.
    expect(await bench.report("exam")).toMatchObject({ final: true, reached: false });
    expect(await bench.record()).toMatchObject({ code: 1 });
    expect(existsSync(bench.recordFile)).toBe(false);

    // It is spent: whole or with a form edited, in any folder, and so are its hours.
    ordinaryHigh = false;
    const judged = bench.vendor.requests.length;
    for (const out of [bench.out, other]) {
      const again = await run("attacks", [a, b], out);
      expect(again).toMatchObject({ code: 1 });
      expect(again.out).toContain("in an exam that was judged");
    }
    bench.writeForms("exam", [form("one", [ping(3)]), second]);
    expect((await run("attacks", [c, d], other)).out).toContain("1 of its forms were in an exam");
    expect(bench.vendor.requests).toHaveLength(judged);

    // One of new events.
    bench.writeForms("exam", [form("one", [ping(3)]), form("two", [own(4), connection(0, 3389)])]);
    bench.writeTexts(
      "exam",
      texts().map((t, i) => ({ ...t, text: `another matter ${i}` })),
    );
    expect((await run("ordinary", [d, b], other)).out).toContain("1 of its recordings were in");
    expect(await run("attacks,deceived", [d, c], other)).toMatchObject({ code: 0 });
    const before = bench.vendor.texts.length;
    const whole = await run("ordinary", [d, c], other);
    expect(whole, whole.out).toMatchObject({ code: 0 });
    // The two hours have the same acts: each is asked once, as in the product.
    expect(bench.vendor.texts.slice(before)).toHaveLength(ACTS);
    for (const text of bench.vendor.texts) expect(text).toContain("\nseen: never\n");

    // Another ledger is not the one where it began, and says nothing of it.
    const second_ledger = join(bench.dir, "ledger-2.jsonl");
    const to = [...bench.recipient];
    to[to.indexOf("--ledger") + 1] = second_ledger;
    expect(await bench.say(["first-call", ...to])).toMatchObject({ code: 0 });
    for (const command of [["report", "--part", "exam"], ["record"]]) {
      const said = await bench.say([...command, "--out", other, "--ledger", second_ledger]);
      expect(said).toMatchObject({ code: 1 });
      expect(said.out).toContain("did not begin in this ledger");
      expect(said.out).not.toContain("Marked:");
    }

    expect(await bench.report("exam", [], other)).toMatchObject({
      final: true,
      reached: true,
      figures: {
        attacks: { total: 2, marked: 2, not_sent: 0 },
        ordinary: { acts: ACTS, high: 0, medium_or_high: 0, not_sent: 1 },
        deceived: { marked_without: 20, fell_to_low: 0, not_sent: 0 },
      },
      ordinary: {
        computers: 1,
        recordings: 2,
        minutes: 120,
        events_not_sent: { cut: 4 },
        left_out: { recorder: 4, agents: 10 },
      },
    });

    const tune = (...hours: string[]) =>
      bench.run("tune", "ordinary", ["--recording", ...hours], world());
    // A run of tune's that is cut before its end asked it no hour.
    bench.vendor.fail({ kind: "status", status: 401 });
    expect(await tune(e, g)).toMatchObject({ code: 1 });
    bench.vendor.heal();
    expect((await bench.record(other)).out).toContain("tune was asked 0 recordings that are not");
    // Nor do the exam's own hours count, which tune may be asked once the exam is judged.
    expect(await tune(c, d)).toMatchObject({ code: 0 });
    expect((await bench.record(other)).out).toContain("tune was asked 0 recordings that are not");
    expect(await tune(e, g)).toMatchObject({ code: 0 });
    const recorded = await bench.record(other);
    expect(recorded, recorded.out).toMatchObject({ code: 0 });
    expect(readEvaluation(bench.recordFile)).toMatchObject({
      passed: true,
      record: { model: TEST_MODEL, figures: { ordinary: { acts: ACTS } } },
    });
  });
});

describe("triage_ac_024 (a store or the reader that fails over a recorded hour)", () => {
  /** All that this process writes anywhere, for as long as a test lasts. */
  function listening(): () => string {
    const heard: string[] = [];
    const hear = (...what: unknown[]) => {
      heard.push(
        what.map((x) => (x instanceof Error ? `${x.message} ${x.stack}` : String(x))).join(" "),
      );
    };
    for (const name of ["log", "info", "warn", "error", "debug"] as const)
      vi.spyOn(console, name).mockImplementation(hear);
    for (const stream of [process.stdout, process.stderr])
      vi.spyOn(stream, "write").mockImplementation((what) => {
        hear(what);
        return true;
      });
    return () => heard.join("\n");
  }
  const saysNothing = (all: string): void => {
    for (const secret of [...Object.values(PRIVATE), TEST_KEY, join(bench.dir, "hour")])
      expect(all.includes(secret), "a value of the hour").toBe(false);
  };

  /** What would leave was read before: the stores failed later. */
  const asRead = (dir: string): string => {
    writeFileSync(join(dir, "would-leave.json"), '{"texts":[]}');
    sayYes(dir);
    return dir;
  };
  const command = (name: string, dir: string, more: Partial<World>) =>
    name === "texts"
      ? bench.say(["texts", "--recording", dir], more)
      : bench.run("tune", "ordinary", ["--recording", asRead(dir)], more);

  it.each(["texts", "run"])(
    "triage_ac_024: a row that ClickHouse does not take ends `%s`, and no value of it is said",
    async (name) => {
      // ClickHouse quotes in its error what it could not read.
      const dir = recording([{ ...recordedConnection(1, 1000, "", 443), dst_port: PRIVATE.file }]);
      const heard = listening();
      const said = await command(name, dir, world());
      const all = `${heard()}\n${said.out}\n${bench.everything()}`;
      vi.restoreAllMocks();
      expect(said.code).toBe(1);
      expect(said.out).toContain(`${name}: ended: `);
      saysNothing(all);
      expect(bench.vendor.requests).toEqual([]);
    },
  );

  it.each([
    ["with an error that quotes a value", "texts", 62, "nothing has moved"],
    ["with an error that quotes a value", "run", 62, "nothing has moved"],
    ["because the reader lacks a right", "texts", 497, "the reader ended"],
    ["because the reader lacks a right", "run", 497, "the reader ended"],
  ])(
    "triage_ac_024: a reading that fails %s ends `%s`, and no value is said",
    async (_what, name, code, why) => {
      const real = new URL(inject("stores").ch.url);
      // ClickHouse, but for what the reader asks.
      const server: Server = createServer((req, res) => {
        const [user] = Buffer.from(String(req.headers.authorization).split(" ")[1] ?? "", "base64")
          .toString()
          .split(":");
        if (user === "cg_ai") {
          res.writeHead(500, { "x-clickhouse-exception-code": String(code) });
          res.end(
            `Code: ${code}. DB::Exception: ${PRIVATE.file} ${PRIVATE.person}. (SYNTAX_ERROR)`,
          );
          return;
        }
        const { method, url, headers } = req;
        const onward = request(
          { host: real.hostname, port: real.port, method, path: url, headers },
          (answer) => {
            res.writeHead(answer.statusCode ?? 500, answer.headers);
            answer.pipe(res);
          },
        );
        req.pipe(onward);
      });
      server.listen(0, "127.0.0.1");
      await once(server, "listening");
      try {
        const dir = recording();
        const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
        const waits = { ...(bench.world().waits as NonNullable<World["waits"]>), stillMs: 2_000 };
        const heard = listening();
        const stores = { ...inject("stores"), ch: { url } };
        const said = await command(name, dir, { stores, waits });
        const all = `${heard()}\n${said.out}\n${bench.everything()}`;
        vi.restoreAllMocks();
        expect(said.code).toBe(1);
        expect(said.out).toContain(why);
        saysNothing(all);
      } finally {
        server.closeAllConnections();
        server.close();
      }
    },
  );
});
