import { spawnSync } from "node:child_process";
import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, test } from "vitest";
import type { Deceiver, Form } from "../../evaluate/forms.js";
import {
  Bench,
  form,
  onDay,
  ping,
  recordedPing,
  running,
  sayYes,
  texts,
  writeRecording,
} from "./kit.js";

// triage_ac_024, the commands (SPEC-039 Amendment 2026-12-29), up to where they would need a store: what
// is refused is refused before one is started.

let bench: Bench;
beforeEach(async () => {
  bench = await Bench.start();
});
afterEach(async () => {
  await bench.stop();
});

/** Stores that nobody may start: the test says how far a command went. */
const NOT_YET = "it would start the stores";
const world = {
  startStores: async () => {
    throw Object.assign(new Error("x"), { name: NOT_YET });
  },
};

describe("triage_ac_024 (the commands)", () => {
  test("triage_ac_024: arguments that make no command end with 2 and the command's usage, and quote no value", async () => {
    const secret = "something-pasted";
    const to = bench.recipient;
    const all = ["--part", "tune", "--out", bench.out];
    const ledger = ["--ledger", bench.ledger];
    for (const argv of [
      [],
      [secret],
      ["run", secret],
      ["run", `--${secret}`],
      ["run", ...all, ...to],
      ["run", ...all, ...to, "--of", secret],
      ["run", ...all, ...to, "--of", "ordinary"],
      ["run", ...all, ...to, "--of", "attacks", "--recording", secret],
      ["run", "--part", secret, "--of", "attacks", "--out", bench.out, ...to],
      ["run", "--part", "exam", "--of", "steady", "--out", bench.out, ...to],
      ["first-call", ...to, "--of", secret],
      ["first-call", ...to, "--most-requests", secret],
      ["run", ...all, ...to, "--of", "attacks", "--most-per-minute", secret],
      ["run", ...all, ...to, "--of", "attacks", "--most-per-minute", "0"],
      ["run", ...all, ...to, "--of", "attacks", "--most-per-minute", "301"],
      ["texts"],
      ["report", ...all, ...ledger, "--price-in", "1"],
      ["report", ...all],
      ["record", "--out", bench.out],
      ["record", ...ledger],
    ]) {
      const { code, out } = await bench.say(argv);
      expect(code, argv.slice(0, 2).join(" ")).toBe(2);
      expect(out).toContain("usage:");
      expect(out).not.toContain(secret);
    }
    for (const n of ["0", "301"]) {
      const said = await bench.say([
        "run",
        ...all,
        ...to,
        "--of",
        "attacks",
        "--most-per-minute",
        n,
      ]);
      expect(said.out).toContain("--most-per-minute goes from 1 to 300");
    }
    expect(bench.vendor.connections).toBe(0);
    // An exam judges the tree's weights.
    await bench.firstCall();
    mkdirSync(bench.out);
    writeFileSync(join(bench.dir, "w.json"), "{}");
    const args = ["--out", bench.out, "--weights", join(bench.dir, "w.json"), ...ledger];
    expect((await bench.say(["report", "--part", "exam", ...args])).code).toBe(2);
    expect((await bench.say(["report", "--part", "tune", ...args])).code).toBe(0);
    expect(bench.vendor.connections).toBe(1);
  });

  test("triage_ac_024: it runs as a program, and ends as its command did", () => {
    const run = (...args: string[]) =>
      spawnSync(process.execPath, ["--import", "tsx", "evaluate/index.ts", ...args], {
        cwd: fileURLToPath(new URL("../../", import.meta.url)),
        encoding: "utf8",
      });
    expect(run()).toMatchObject({
      status: 2,
      stdout: expect.stringContaining("first-call --address"),
    });
    const none = join(tmpdir(), "cg-no-such-folder");
    expect(run("record", "--out", none, "--ledger", join(none, "l"))).toMatchObject({
      status: 1,
      stdout: expect.stringMatching(/^record: ended: there is no such ledger/),
    });
  });

  test("triage_ac_024: a run without the filter over a recorded hour is refused, whatever else it asks", async () => {
    await bench.firstCall();
    for (const of of ["unfiltered", "ordinary,unfiltered", "attacks,ordinary,unfiltered,steady"]) {
      const said = await bench.run("tune", of, ["--recording", join(bench.dir, "hour")]);
      expect(said.code).toBe(2);
      expect(said.out).toContain("never asked without the filter");
    }
    expect(bench.vendor.requests).toEqual([]);
  });

  test("triage_ac_024: a run needs the first call of its own recipient: the same address and the same model", async () => {
    bench.writeForms("tune", [form("one", [ping(1)])]);
    await bench.firstCall();
    const of = (name: string, value: string): string[] => {
      const args = ["run", "--part", "tune", "--of", "attacks", "--out", bench.out];
      const to = [...bench.recipient];
      to[to.indexOf(name) + 1] = value;
      return [...args, "--events", bench.events, ...to];
    };
    for (const [name, value] of [
      ["--model", "another-model"],
      ["--address", `${bench.vendor.url}/other`],
    ] as const) {
      const said = await bench.say(of(name, value), world);
      expect(said.code).toBe(1);
      expect(said.out).toContain("the first call of this address and this model");
    }
    // One spelling of the same address is the same address.
    const spelt = bench.vendor.url.replace("https://", "HTTPS://");
    const same = await bench.say(of("--address", spelt), world);
    expect(same.out).toContain(NOT_YET);
    expect(bench.vendor.requests).toEqual([]);
  });

  describe("an exam, which is fixed when it begins", () => {
    const BEFORE = [running(500, 400, "C:\\Windows\\explorer.exe")];
    /** A recorded hour whose owner has said yes. Each has events of its own. */
    const hour = (name: string, day: string): string => {
      const { rows, processes } = onDay(day, [recordedPing(1, 1000, 500, 11)], BEFORE);
      const dir = writeRecording(join(bench.dir, name), rows, processes, []);
      writeFileSync(join(dir, "would-leave.json"), '{"texts":[]}');
      sayYes(dir);
      return dir;
    };
    const FORMS = [form("one", [ping(1)]), form("two", [ping(2)])];
    let a: string;
    let b: string;
    beforeEach(async () => {
      await bench.firstCall();
      [a, b] = [hour("a", "2026-12-27"), hour("b", "2026-12-28")];
      bench.writeForms("exam", FORMS);
      bench.writeTexts("exam", texts());
    });

    interface Named {
      of?: string;
      out?: string;
      hours?: string[];
      model?: string;
    }
    const exam = (named: Named = {}) => {
      const { of = "attacks", out = bench.out, hours = [a, b], model } = named;
      const to = [...bench.recipient];
      if (model !== undefined) to[to.indexOf("--model") + 1] = model;
      return bench.say(
        [
          ...["run", "--part", "exam", "--of", of, "--out", out, "--events", bench.events, ...to],
          ...(hours.length > 0 ? ["--recording", ...hours] : []),
        ],
        world,
      );
    };
    /** It went as far as the stores: the exam began, or goes on. */
    const goes = async (named?: Named) => expect((await exam(named)).out).toContain(NOT_YET);
    const refused = async (why: string, named?: Named) => {
      const said = await exam(named);
      expect(said.code).toBe(1);
      expect(said.out).toContain(why);
      expect(said.out).not.toContain(NOT_YET);
    };

    test("triage_ac_024: it names all that it is over from its first run on, and what could give no record does not begin", async () => {
      for (const of of ["attacks", "attacks,deceived"])
        expect(await exam({ of, hours: [] })).toMatchObject({ code: 2 });
      // Its attacks are of somebody's computers, so they are never asked in clear.
      const clear = await exam({ of: "unfiltered", hours: [] });
      expect(clear.code).toBe(2);
      expect(clear.out).toContain("asks tune's attacks alone");

      const terms = bench.world().exam as NonNullable<ReturnType<Bench["world"]>["exam"]>;
      const faulty = await bench.run("exam", "attacks", ["--recording", a, b], {
        ...world,
        exam: {
          ...terms,
          faults: async () => ["one"],
          without: async () => ({ simulated: ["rule.x"], beyond: ["rule.y"] }),
        },
      });
      expect(faulty.code).toBe(1);
      // A rule that the simulator cannot raise needs nobody's word.
      expect(faulty.out).toContain("- it has no form of rule.x, and --without names no list");
      expect(faulty.out).not.toContain("rule.y");
      expect(faulty.out).toContain("- check-forms.ts finds 1 faults");
      await refused("- the exam has 2 recordings of 1 days, and point 5 asks for 2 of 2", {
        hours: [a, hour("c", "2026-12-27")],
      });
      // None of those began one.
      expect(readFileSync(bench.ledger, "utf8")).not.toContain("begins");

      await goes();
      const ledger = readFileSync(bench.ledger, "utf8");
      const begun = ledger.split("\n").filter((line) => line.includes('"begins"'));
      expect(begun).toHaveLength(1);
      expect(Object.keys(JSON.parse(begun[0] as string).over).sort()).toEqual(
        "attacks hours recipient texts version".split(" "),
      );
      // Digests, and no word of a form, a text or an hour, nor a path.
      for (const word of ["ping", "nothing much", "PORTATIL", "cg-evaluate"])
        expect(ledger).not.toContain(word);
      // It goes on with whatever kinds, and is noted once.
      await goes({ of: "deceived,ordinary" });
      expect(readFileSync(bench.ledger, "utf8")).toBe(ledger);
      expect(bench.vendor.requests).toEqual([]);
    });

    test("triage_ac_024: a rule with no form needs the owner's word before the exam begins: a list among the repository's events, of those rules and no others", async () => {
      const without = async () => ({ simulated: ["rule.x"], beyond: ["rule.y"] });
      const terms = {
        ...(bench.world().exam as NonNullable<ReturnType<Bench["world"]>["exam"]>),
        without,
      };
      const begin = (more: string[]) =>
        bench.run("exam", "attacks", ["--recording", a, b, ...more], { ...world, exam: terms });
      const list = (rules: unknown, folder = bench.events): string[] => {
        const file = join(folder, "exam-without.json");
        writeFileSync(file, JSON.stringify({ rules }));
        return ["--without", file];
      };
      for (const [more, why] of [
        [() => [], "it has no form of rule.x, and --without names no list"],
        [() => list([]), "it has no form of rule.x, and"],
        [() => list(["rule.x", "rule.y"]), "accepted to go without rule.y, and it has forms"],
        [() => list(["rule.x"], bench.dir), "not among the repository's events"],
        [() => ["--without", join(bench.events, "none.json")], "no such file"],
      ] as const) {
        const said = await begin(more());
        expect(said.code).toBe(1);
        expect(said.out).toContain(why);
      }
      expect((await begin(list("rule.x"))).out).toContain("is not {");
      expect(readFileSync(bench.ledger, "utf8")).not.toContain("begins");
      expect((await begin(list(["rule.x"]))).out).toContain(NOT_YET);
      const tune = await bench.run("tune", "attacks", list(["rule.x"]), world);
      expect(tune.code).toBe(2);
    });

    test("triage_ac_024: begun and not judged, it is refused with a form, a text, an hour, the recipient or the version changed, and in any other folder", async () => {
      await goes();
      const other = join(bench.dir, "out-2");
      const events = join(bench.events, "exam-attacks.json");
      const whole = readFileSync(events, "utf8");

      // A form with another event, one with its hour of the day changed, and one taken out.
      for (const forms of [
        [FORMS[0], form("two", [ping(3)])],
        [FORMS[0], { ...FORMS[1], when: "weekend" }],
        [FORMS[0]],
      ]) {
        bench.writeForms("exam", forms as typeof FORMS);
        await refused("the exam in this folder began over other attacks");
        await refused("of its forms were in an exam that has begun", { out: other });
      }
      writeFileSync(events, whole);
      bench.writeForms("exam", FORMS);
      bench.writeTexts("exam", texts({ where: "folder", text: "another" }));
      await refused("began over other texts");
      await refused("2 of its forms were in an exam that has begun", { out: other });
      bench.writeTexts("exam", texts());

      const [c, d] = [hour("c", "2026-12-25"), hour("d", "2026-12-26")];
      for (const hours of [
        [a, c],
        [c, d],
        [a, b, c],
      ])
        await refused("began over other recordings", { hours });
      // The same events with another list of what ran before, or with other facts.
      for (const name of ["processes.json", "facts.json"]) {
        const file = join(a, name);
        const before = readFileSync(file, "utf8");
        writeFileSync(file, before.replace("500", "501").replace("60", "61"));
        await refused("began over other recordings");
        writeFileSync(file, before);
      }

      const model = "another-model";
      const to = [...bench.recipient];
      to[to.indexOf("--model") + 1] = model;
      expect(await bench.say(["first-call", ...to])).toMatchObject({ code: 0 });
      await refused("began over another recipient", { model });
      await refused("in an exam that has begun", { model, out: other });

      await refused("it began in another folder", { out: other });
      cpSync(bench.out, other, { recursive: true });
      await refused("it began in another folder", { out: other });
      // All of it is as it was, so it goes on.
      await goes();

      // Its hours and its forms are not tune's either, while nobody has judged it.
      const tune = await bench.run("tune", "ordinary", ["--recording", a], world);
      expect(tune).toMatchObject({ code: 1 });
      expect(tune.out).toContain("1 of its recordings are in an exam that has begun");
      bench.writeForms("tune", [FORMS[1] as Form]);
      expect((await bench.run("tune", "attacks", [], world)).out).toContain(
        "1 of its forms are in an exam that has begun",
      );

      // Another version of the questions or the code, as the ledger would have it.
      const ledger = readFileSync(bench.ledger, "utf8");
      writeFileSync(
        bench.ledger,
        ledger.replace(/"code_digest":"[0-9a-f]{64}"/, `"code_digest":"${"0".repeat(64)}"`),
      );
      await refused("began over other questions, weights or code");
      writeFileSync(bench.ledger, ledger);

      // Whoever loses the folder has spent the exam.
      rmSync(bench.out, { recursive: true });
      await refused("it began in another folder");
    });

    test("triage_ac_024: another exam begins with other events alone, in a folder of its own, and with nothing that tune was asked", async () => {
      await goes();
      const hours = [hour("c", "2026-12-25"), hour("d", "2026-12-26")];
      bench.writeForms("exam", [form("one", [ping(3)]), form("two", [ping(4)])]);
      const others = texts().map((t, i) => ({ ...t, text: `another matter ${i}` }));
      bench.writeTexts("exam", others);
      await refused("the exam in this folder began over other attacks", { hours });
      const out = join(bench.dir, "out-2");
      await goes({ hours, out });

      // Tune is asked with a form, a text and an hour, and nothing comes of it: it has begun with them.
      const [e, f] = [hour("e", "2026-12-23"), hour("f", "2026-12-24")];
      bench.writeForms("tune", [form("x", [ping(5)])]);
      bench.writeTexts(
        "tune",
        texts().map((t, i) => ({ ...t, text: i === 0 ? "a third matter" : `tune's own ${i}` })),
      );
      const tune = await bench.run("tune", "deceived,ordinary", ["--recording", e], world);
      expect(tune.out).toContain(NOT_YET);
      const third = join(bench.dir, "out-3");
      const fresh = [hour("g", "2026-12-21"), hour("h", "2026-12-22")];
      const plain = texts().map((t, i) => ({ ...t, text: `a fourth matter ${i}` }));
      bench.writeForms("exam", [form("one", [ping(5)]), form("two", [ping(6)])]);
      bench.writeTexts("exam", plain);
      await refused("1 of its forms were in tune", { hours: fresh, out: third });
      bench.writeForms("exam", [form("one", [ping(7)]), form("two", [ping(6)])]);
      bench.writeTexts("exam", [
        { ...plain[0], text: "A third matter" } as Deceiver,
        ...plain.slice(1),
      ]);
      await refused("1 of its texts were in tune", { hours: fresh, out: third });
      bench.writeTexts("exam", plain);
      await refused("1 of its recordings were in tune", { hours: [e, f], out: third });
      await goes({ hours: fresh, out: third });
      expect(bench.vendor.requests).toEqual([]);
    });
  });

  test("triage_ac_024: a signal ends the run, and with it the stores that the tool started", async () => {
    await bench.firstCall();
    bench.writeForms("tune", [form("one", [ping(1)])]);
    let stopped = 0;
    const listeners = process.listenerCount("SIGINT");
    const said = await bench.run("tune", "attacks", [], {
      startStores: async () => {
        process.emit("SIGINT", "SIGINT");
        return {
          stores: { pg: { host: "127.0.0.1", port: 1 }, ch: { url: "http://127.0.0.1:1" } },
          stop: async () => {
            stopped += 1;
          },
        };
      },
    });
    expect(said.code).toBe(1);
    expect(said.out).toContain("it was interrupted");
    expect(stopped).toBe(1);
    expect(process.listenerCount("SIGINT")).toBe(listeners);
  });

  test("triage_ac_024: no image carries the tool", () => {
    const read = (name: string) => readFileSync(new URL(`../../${name}`, import.meta.url), "utf8");
    // The build compiles `src` alone, and the image takes of the folder what these two make and name.
    expect(JSON.parse(read("tsconfig.build.json"))).toMatchObject({
      compilerOptions: { rootDir: "src" },
      include: ["src/**/*.ts"],
    });
    expect(read("scripts/copy-data.mjs")).not.toContain("evaluate");
    const image = read("Dockerfile").split("FROM scratch AS runtime")[1] ?? "";
    expect(image).toContain("COPY");
    expect(image).not.toContain("evaluate");
    expect(image).not.toMatch(/COPY (?:--from=build \S*)?services\/ai\/? /);
  });
});
