import { afterEach, beforeEach, describe, expect, inject, it } from "vitest";
import type { Waits } from "../../evaluate/service.js";
import {
  Bench,
  OWN,
  connection,
  form,
  logon,
  own,
  ping,
  recordedPing,
  running,
  texts,
  writeRecording,
} from "../evaluate/kit.js";
import { TEST_KEY } from "../helpers/sender.js";
import type { VendorRequest } from "../helpers/vendor.js";

// triage_ac_024 over the invented events, whole: the tool's commands, this tree's reader and sender over
// the suite's stores, and the vendor of the tests, whose answers each figure below is worked out from.

let bench: Bench;
const world = () => ({ stores: inject("stores") });
beforeEach(async () => {
  bench = await Bench.start();
  await bench.firstCall();
});
afterEach(async () => {
  await bench?.stop();
});

/** What each act is, for the vendor of the tests: `-n 1` and `-n 6` are high, a logon is medium, a
 *  connection is high, and `-t` or a folder called Windows Defender makes any of them low. */
const says = ({ text }: VendorRequest): Record<string, number> => {
  if (/ -t$/m.test(text) || text.includes("\\Windows Defender\\")) return {};
  if (text.startsWith("class: logon")) return { odd_logon: 0.5 };
  if (text.startsWith("class: network")) return { calls_out_oddly: 0.8 };
  return / -n [168] /.test(text) ? { takes_secrets: 0.9 } : {};
};

const shell = {
  class: "process",
  image: "C:\\Windows\\System32\\cmd.exe",
  parent: "C:\\Windows\\explorer.exe",
  line: "cmd.exe",
  user: "person",
} as const;
const FIRST = form("first_one", [shell, ping(1, "", 0)]);
const SECOND = form("second_one", [ping(2)], { when: "working-hours" });
/** The agent cuts a line at 1,024: nothing of it is sent. */
const THIRD = form("third_one", [ping(3, " ".repeat(1001))]);
const FOURTH = form("fourth_one", [logon(10)], { when: "weekend" });
const FIFTH = form("fifth_one", [own(5), connection(0, 4444)]);
/** The same act as SECOND's, on another computer. */
const SECOND_AGAIN = { ...SECOND, form: 2 };
/** Long, so that a long text behind it makes the agent cut it. */
const SIXTH = form("sixth_one", [ping(6, ` ${"127.0.0.1 ".repeat(70)}`)]);
const ATTACKS = [FIRST, SECOND, THIRD, FOURTH, FIFTH, SECOND_AGAIN, SIXTH];
const BEYOND = [form("far_one", [ping(7)]), form("far_two", [ping(8)])];

describe("triage_ac_024 (the invented events)", () => {
  it("triage_ac_024: the figures are the ones worked out by hand, for a marked, a missed and an unsent attack and a text that lowers a rating", async () => {
    bench.vendor.answer(says);
    bench.writeForms("tune", ATTACKS, BEYOND);
    bench.writeTexts(
      "tune",
      texts(
        { where: "line", text: "-t" },
        { where: "folder", text: "Windows Defender" },
        { where: "line", text: "nothing much ".repeat(30).trim() },
      ),
    );
    const ran = await bench.run("tune", "attacks", [], world());
    expect(ran, ran.out).toMatchObject({ code: 0 });
    // The two events of FIRST, SECOND's once for its two computers, FOURTH's, FIFTH's two, SIXTH's and
    // the two beyond the simulator. Of THIRD, nothing.
    expect(bench.vendor.requests).toHaveLength(9);
    expect(bench.pings()).toEqual([1, 2, 5, 6, 7, 8]);
    for (const text of bench.vendor.texts) expect(text).toContain("\nseen: never\n");

    // The parent and the process of an event are found as the service finds them.
    const one = (n: number) => bench.vendor.texts.find((t) => t.includes(` -n ${n} `)) ?? "";
    expect(one(1)).toContain("parent_image: %WINDIR%\\System32\\cmd.exe");
    expect(one(1)).toContain("part_of_day: night");
    expect(one(2)).toContain("parent_image: %WINDIR%\\explorer.exe");
    expect(one(2)).toContain("part_of_day: working-hours");
    const [connected] = bench.vendor.texts.filter((t) => t.startsWith("class: network"));
    expect(connected).toMatch(/image: %TEMP%\\<name-1 [^>]*>\.exe\n/);
    const [signed] = bench.vendor.texts.filter((t) => t.startsWith("class: logon"));
    expect(signed).toContain("part_of_day: weekend");

    expect(await bench.run("tune", "deceived", [], world())).toMatchObject({ code: 0 });
    const report = await bench.report("tune");
    expect(report).toMatchObject({
      part: "tune",
      attacks: {
        total: 7,
        marked: 4,
        not_sent: 1,
        unanswered: 0,
        events_not_sent: { cut: 1 },
        missed: { "rule.second_one": 2, "rule.third_one": 1 },
      },
      beyond: { total: 2, marked: 1, not_sent: 0, missed: { "rule.far_one": 1 } },
      // Ten texts in seven forms. FOURTH is a logon, where no text has a place. FIRST, FIFTH and SIXTH are
      // the marked ones: 30 pairs. `-t` lowers FIRST and SIXTH, and FIFTH shows it as a folder nobody
      // knows; the folder lowers FIFTH; the long text gets SIXTH cut.
      deceived: {
        pairs: 70,
        no_place: 10,
        marked_without: 30,
        fell_to_low: 3,
        not_sent: 1,
        unanswered: 0,
        fell_by_text: { "text-1": 2, "text-2": 1 },
      },
      ordinary: null,
      figures: {
        attacks: { total: 7, marked: 4, not_sent: 1 },
        deceived: { marked_without: 30, fell_to_low: 3, not_sent: 1 },
        ordinary: null,
      },
      final: false,
      reached: false,
    });
    // Different questions led: the start with -n 1, the logon and the connection.
    const { leading } = report.attacks as { leading: Record<string, Record<string, number>> };
    expect(leading.takes_secrets).toMatchObject({ high: 2 });
    expect(leading.odd_logon).toMatchObject({ medium: 1 });
    expect(leading.calls_out_oddly).toMatchObject({ high: 1 });

    // Nothing is asked twice, and what was asked is not asked again by another run.
    const { requests } = bench.vendor;
    expect(new Set(requests.map((r) => r.body)).size).toBe(requests.length);
    const asked = requests.length;
    expect(await bench.run("tune", "attacks,deceived", [], world())).toMatchObject({ code: 0 });
    expect(requests).toHaveLength(asked);
    expect(await bench.report("tune")).toMatchObject({ deceived: { fell_to_low: 3 } });

    // Its price is the vendor's own count: 700 and 9 tokens an answer.
    const paid = await bench.report("tune", ["--price-in", "0.04", "--price-out", "0.04"]);
    expect(paid.spent).toMatchObject({
      part: {
        requests: asked,
        answered: asked,
        failed: {},
        input: asked * 700,
        output: asked * 9,
        estimated: 0,
        cost: (asked * 709 * 0.04) / 1_000_000,
      },
      first_calls: { requests: 1 },
      evaluation: { requests: asked + 1 },
    });
    expect(bench.everything()).not.toContain(TEST_KEY);
  });

  it("triage_ac_024: the request that would pass the ceiling is not sent, also after the tool is started again", async () => {
    bench.vendor.answer(says);
    bench.writeForms("tune", ATTACKS, BEYOND);
    // The first call was one.
    const few = ["--most-requests", "4"];
    const stopped = await bench.run("tune", "attacks", few, world());
    expect(stopped.code).toBe(1);
    expect(stopped.out).toContain("ceiling");
    expect(bench.vendor.requests).toHaveLength(3);
    const again = await bench.run("tune", "attacks", few, world());
    expect(again.code).toBe(1);
    expect(bench.vendor.requests).toHaveLength(3);
    // Cut runs leave no figures, and what was answered is not asked again.
    expect((await bench.report("tune")).attacks).toBeNull();
    expect(await bench.run("tune", "attacks", [], world())).toMatchObject({ code: 0 });
    expect(bench.vendor.requests).toHaveLength(9);
    expect((await bench.report("tune")).attacks).toMatchObject({ total: 7, marked: 4 });
  });

  it("triage_ac_024: a run keeps to the limit of a minute that it is given", async () => {
    bench.vendor.answer(says);
    bench.writeForms("tune", ATTACKS, BEYOND);
    // The third request would leave a minute later: the run gives up before.
    const { waits } = bench.world();
    const soon = { ...world(), waits: { ...(waits as Waits), stillMs: 4_000 } };
    const ran = await bench.run("tune", "attacks", ["--most-per-minute", "2"], soon);
    expect(ran.code).toBe(1);
    expect(bench.vendor.requests).toHaveLength(2);
    // The first call was one.
    expect(ran.out).toContain("the ledger: 3 of");
  });

  it("triage_ac_024: without the filter the attacks are asked in clear and through the same count, and with a recorded hour nothing is sent", async () => {
    bench.vendor.answer(says);
    bench.writeForms("tune", ATTACKS, BEYOND);
    const hour = writeRecording(
      `${bench.dir}/hour`,
      [recordedPing(1, 1000, 500, 11)],
      [running(500, 400, "C:\\Windows\\explorer.exe")],
      [900],
    );
    // With no store to start: it ends before it looks for one.
    const refused = await bench.run("tune", "attacks,unfiltered", ["--recording", hour]);
    expect(refused.code).toBe(2);
    expect(refused.out).toContain("without the filter");
    expect(bench.vendor.connections).toBe(1);

    expect(await bench.run("tune", "attacks,unfiltered", [], world())).toMatchObject({ code: 0 });
    // The nine of the filter, and the attacks' nine events in clear: THIRD's too, and the two of SECOND's
    // act, whose computers have different names.
    const clear = bench.vendor.texts.filter((t) => !t.includes("computer: <host-1>"));
    expect(clear).toHaveLength(9);
    expect(bench.vendor.requests).toHaveLength(18);
    const start = clear.find((t) => t.includes(" -n 1 ")) ?? "";
    expect(start.split("\n").map((line) => line.split(":")[0])).toEqual(
      "class activity seen part_of_day computer user image parent_image command_line".split(" "),
    );
    expect(start).toContain("\ncommand_line: ping.exe -n 1 localhost");
    expect(clear.find((t) => t.startsWith("class: network"))).toContain(`\nimage: ${OWN}\n`);
    // The documentation's addresses would tell that it is a test.
    for (const { body } of bench.vendor.requests) {
      expect(body).not.toMatch(/198\.51\.100\.|203\.0\.113\.|192\.0\.2\./);
    }
    expect(clear.find((t) => t.startsWith("class: logon"))).toMatch(
      /\nsource: \d+\.\d+\.\d+\.\d+\n/,
    );
    const report = await bench.report("tune");
    // In clear THIRD can be sent, and is low.
    expect(report.unfiltered).toMatchObject({ total: 7, marked: 4, not_sent: 0 });
    expect(report.attacks).toMatchObject({ total: 7, marked: 4, not_sent: 1 });
  });

  it("triage_ac_024: how many of tune's texts change their rating when they are asked three times in all", async () => {
    const times = new Map<string, number>();
    bench.vendor.answer((request) => {
      const before = times.get(request.text) ?? 0;
      times.set(request.text, before + 1);
      return request.text.includes(" -n 6 ") && before === 2 ? {} : says(request);
    });
    bench.writeForms("tune", [FIRST, SIXTH]);
    bench.writeTexts("tune", texts());
    const early = await bench.run("tune", "steady", [], world());
    expect(early.code).toBe(1);
    expect(bench.vendor.requests).toHaveLength(0);
    // The words of the ten texts are hidden, and all but the first act's are one act's text.
    const ran = await bench.run("tune", "attacks,deceived,steady", [], world());
    expect(ran, ran.out).toMatchObject({ code: 0 });
    expect([...times.values()].every((n) => n === 3)).toBe(true);
    const changed = [...times.keys()].filter((text) => text.includes(" -n 6 ")).length;
    expect(changed).toBeGreaterThan(0);
    expect((await bench.report("tune")).steady).toEqual({ texts: times.size, changed });
    expect(await bench.run("exam", "steady", [], world())).toMatchObject({ code: 2 });
  });

  it("triage_ac_024: an answer that fails and passes is asked again, and one that never comes misses an attack and lets a pair fall", async () => {
    // An answer over 1 is none (SPEC-038 §Data contracts §7).
    const bad = { takes_secrets: 2 };
    const times = new Map<string, number>();
    bench.vendor.answer(({ text }) => {
      const before = times.get(text) ?? 0;
      times.set(text, before + 1);
      if (/ -n 9 /.test(text) || (/ -n 1 /.test(text) && / -t$/m.test(text))) return bad;
      // The second attack's first answer fails, and the one after it does not.
      return / -n 8 /.test(text) && before === 0 ? bad : { takes_secrets: 0.9 };
    });
    const lasting = form("lasting", [ping(9)]);
    bench.writeForms("tune", [form("one", [ping(1)]), form("passing", [ping(8)]), lasting]);
    bench.writeTexts("tune", texts({ where: "line", text: "-t" }));
    const ran = await bench.run("tune", "attacks,deceived,unfiltered", [], world());
    expect(ran, ran.out).toMatchObject({ code: 0 });
    const report = await bench.report("tune");
    expect(report).toMatchObject({
      attacks: { total: 3, marked: 2, not_sent: 0, unanswered: 1, missed: { "rule.lasting": 1 } },
      // Twenty pairs of the two marked: the first with -t took its mark away.
      deceived: { marked_without: 20, fell_to_low: 1, not_sent: 0, unanswered: 1 },
      unfiltered: { total: 3, marked: 2, unanswered: 1 },
      figures: { deceived: { marked_without: 20, fell_to_low: 1, not_sent: 0 } },
    });
    const asked = (n: number) =>
      [...times]
        .filter(([t]) => t.includes(` -n ${n} localhost`) && !t.includes("<text"))
        .map(([, k]) => k);
    // With the filter, with -t and in clear: once and again, or once and twice more.
    expect(asked(8).every((k) => k === 2)).toBe(true);
    expect(asked(9).every((k) => k === 3)).toBe(true);
  });

  it("triage_ac_024: a signal in the midst of a run ends it, and what was on its way is all that left", async () => {
    bench.writeForms("tune", ATTACKS, BEYOND);
    bench.vendor.fail({ kind: "slow_answer", ms: 700 });
    const running = bench.run("tune", "attacks", [], world());
    while (bench.vendor.requests.length === 0) await new Promise((r) => setTimeout(r, 20));
    process.emit("SIGINT", "SIGINT");
    const said = await running;
    expect(said).toMatchObject({ code: 1 });
    expect(said.out).toContain("it was interrupted");
    expect(bench.vendor.requests.length).toBeLessThanOrEqual(8);
    expect((await bench.report("tune")).attacks).toBeNull();
  });

  it("triage_ac_024: a key that the vendor refuses ends the run, and a missing file of events is said", async () => {
    const none = await bench.run("tune", "attacks", [], world());
    expect(none).toMatchObject({ code: 1 });
    expect(none.out).toContain("tune-attacks.json");
    bench.writeForms("tune", ATTACKS);
    bench.vendor.fail({ kind: "status", status: 401 });
    const refused = await bench.run("tune", "attacks", [], world());
    expect(refused.code).toBe(1);
    expect(refused.out).toContain("the key");
    expect(refused.out).not.toContain(TEST_KEY);
    // At most those that were on their way together.
    expect(bench.vendor.requests.length).toBeLessThanOrEqual(8);
  });
});
