// The measurement instruments of #61 and r (docs/product/sizing-note.md) and their lab venue
// (docs/product/validation-plan.md, *What Claude Code prepares*, P2): the shared ladder and
// generators (P2.1), the shared analysis (P2.2), the endpoint's part and its dry mode (P2.3,
// P2.6, P2.7), the server's export (P2.4) and r's mode (P2.5). No agent and no backend: the
// instruments' own runs are E12's.
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, test } from "vitest";
import {
  type EventRow,
  GENERATORS,
  type StepRecord,
  chMs,
  classRates,
  parseLadder,
  parseLogmanLost,
  rate,
  readLadder,
  stepArrivals,
  summarizeAgentLog,
} from "../bench/measure/analysis.js";
import { analyzeRun61, analyzeRunR, nodeListedAs } from "../bench/measure/lab-analyze.js";
import {
  SESSIONS,
  agentIdFrom,
  logFiles,
  parseArgs,
  refusalOf,
  selectLogLines,
  serverPortsFromToml,
} from "../bench/measure/lab-endpoint.mjs";
import { AGENT_ETW_SESSIONS } from "./helpers/marquee-agent.js";

const BENCH = fileURLToPath(new URL("../bench/measure/", import.meta.url));
const ENDPOINT = join(BENCH, "lab-endpoint.mjs");
const source = (name: string) => readFileSync(join(BENCH, name), "utf8");

/** A ClickHouse DateTime64(9) text, as the exports read `time`, for an epoch in ms. */
function chTime(ms: number): string {
  const iso = new Date(ms).toISOString(); // 2026-12-09T10:00:01.000Z
  return `${iso.slice(0, 10)} ${iso.slice(11, 23)}000000`;
}

const T0 = Date.parse("2026-12-09T10:00:00.000Z");

function row(over: Partial<EventRow> & { at: number }): EventRow {
  const { at, ...rest } = over;
  return {
    class_uid: 1007,
    activity_id: 1,
    process_pid: 1,
    process_uid: "u",
    process_parent_pid: null,
    image_file_name: "C:\\Windows\\System32\\cmd.exe",
    src_port: null,
    dst_port: null,
    net_direction: null,
    time: chTime(at),
    ...rest,
  };
}

function runNode(args: string[], timeoutMs: number) {
  return spawnSync(process.execPath, args, { encoding: "utf8", timeout: timeoutMs });
}

describe("P2.1: one ladder and one set of generators", () => {
  test("the ladder is the sizing note's: 13 steps of 60 s, 15 s quiet, 90 s tail", () => {
    const ladder = readLadder();
    expect(ladder.stepMs).toBe(60_000);
    expect(ladder.quietMs).toBe(15_000);
    expect(ladder.tailMs).toBe(90_000);
    expect(ladder.settleMs).toBe(30_000);
    expect(ladder.perWorker).toEqual({ proc: 40, tcp: 500 });
    expect(ladder.steps.map((s) => [s.name, s.proc, s.tcp])).toEqual([
      ["proc_25", 25, 0],
      ["proc_50", 50, 0],
      ["proc_100", 100, 0],
      ["proc_200", 200, 0],
      ["tcp_250", 0, 250],
      ["tcp_500", 0, 500],
      ["tcp_1000", 0, 1000],
      ["tcp_2000", 0, 2000],
      ["tcp_4000", 0, 4000],
      ["both_25_250", 25, 250],
      ["both_50_500", 50, 500],
      ["both_100_1000", 100, 1000],
      ["both_200_2000", 200, 2000],
    ]);
  });

  test("a malformed ladder is refused", () => {
    const good = JSON.parse(source("ladder.json"));
    expect(() => parseLadder({ ...good, steps: [] })).toThrow();
    expect(() => parseLadder({ ...good, stepMs: -1 })).toThrow();
    expect(() =>
      parseLadder({ ...good, steps: [...good.steps, { name: "proc_25", proc: 1, tcp: 0 }] }),
    ).toThrow(/proc_25/);
    expect(() => parseLadder({ ...good, steps: [{ name: "x", proc: -5, tcp: 0 }] })).toThrow();
  });

  test("each generator is one file, which both instruments run", () => {
    for (const path of Object.values(GENERATORS)) {
      expect(existsSync(path), path).toBe(true);
    }
    const inProcess = source("measure-61.test.ts");
    expect(inProcess).not.toMatch(/require\("node:/);
    expect(inProcess).toMatch(/GENERATORS\.proc/);
    expect(inProcess).toMatch(/GENERATORS\.tcpServer/);
    expect(inProcess).toMatch(/GENERATORS\.tcp\b/);
    expect(inProcess).toMatch(/readLadder\(\)/);
    const endpoint = source("lab-endpoint.mjs");
    for (const file of [
      "generators/proc-worker.cjs",
      "generators/tcp-server.cjs",
      "generators/tcp-worker.cjs",
      "ladder.json",
    ]) {
      expect(endpoint).toContain(file);
    }
  });
});

describe("P2.2: one analysis", () => {
  test("chMs reads ClickHouse's DateTime64 text as UTC milliseconds", () => {
    expect(chMs("2026-12-09 10:00:01.250000000")).toBe(T0 + 1250);
  });

  test("rate: mean, aligned and sliding peaks, quantiles, over [t0, t1)", () => {
    const r = rate([100, 200, 300, 1500, 9999, 10_000, -1], 0, 10_000);
    expect(r).toEqual({
      events: 5,
      mean_per_s: 0.5,
      max_aligned_1s: 3,
      max_sliding_1s: 3,
      max_sliding_10s_per_s: 0.5,
      p50_1s: 0,
      p99_1s: 3,
      p999_1s: 3,
      seconds_with_events: 3,
      seconds: 10,
    });
  });

  test("stepArrivals attributes each row as measure_61 always has", () => {
    const record: StepRecord = {
      name: "both_25_250",
      procRate: 25,
      tcpRate: 250,
      startMs: T0,
      endMs: T0 + 60_000,
      procWorkers: [100],
      made: { processes: 2, procFailed: 0, connections: 1, tcpFailed: 0 },
      lostBefore: { lines: ["Events Lost: 5"], lost: 5 },
      lostAfter: { lines: ["Events Lost: 7"], lost: 7 },
    };
    const notepad = "C:\\Windows\\notepad.exe";
    const rows = [
      row({ at: T0 + 1000, process_parent_pid: 100, process_uid: "u1" }),
      row({ at: T0 + 2000, process_parent_pid: 100, process_uid: "u2" }),
      row({ at: T0 + 3000, activity_id: 2, process_uid: "u1" }),
      row({ at: T0 + 4000, class_uid: 4001, net_direction: "outbound", dst_port: 5555 }),
      row({ at: T0 + 4000, class_uid: 4001, net_direction: "inbound", dst_port: 5555 }),
      row({ at: T0 + 5000, process_parent_pid: 100, image_file_name: notepad }),
      row({ at: T0 + 5000, process_parent_pid: 999, process_uid: "u9" }),
      row({ at: T0 + 6000, class_uid: 4001, net_direction: "outbound", dst_port: 6666 }),
      // Outside [start - 1 s, end + 5 s]: not this step's.
      row({ at: T0 + 70_000, process_parent_pid: 100, process_uid: "u3" }),
      row({ at: T0 - 1500, process_parent_pid: 100, process_uid: "u4" }),
    ];
    const [step] = stepArrivals(rows, [record], 5555);
    expect(step).toEqual({
      name: "both_25_250",
      process_rate: 25,
      tcp_rate: 250,
      event_rate_made: 0.1,
      made: record.made,
      arrived: { launches: 2, terminates: 1, connects: 1, accepts: 1, other_events: 3 },
      missing: 1,
      session_lost_before: 5,
      session_lost_after: 7,
      session_lost_in_step: 2,
      logman_after: ["Events Lost: 7"],
      ms: 60_000,
    });
  });

  test("stepArrivals: a step whose logman reading failed has no loss in step", () => {
    const record: StepRecord = {
      name: "proc_25",
      procRate: 25,
      tcpRate: 0,
      startMs: T0,
      endMs: T0 + 1000,
      procWorkers: [],
      made: { processes: 0, procFailed: 0, connections: 0, tcpFailed: 0 },
      lostBefore: { lines: ["logman failed: x"], lost: null },
      lostAfter: { lines: [], lost: 3 },
    };
    const [step] = stepArrivals([], [record], 1);
    expect(step?.session_lost_in_step).toBeNull();
    expect(step?.missing).toBe(0);
  });

  test("classRates: classes apart, the excluded ports counted apart, launches by name", () => {
    const notepad = "C:\\Windows\\notepad.exe";
    const rows = [
      row({ at: 1000, image_file_name: notepad }),
      row({ at: 2000, activity_id: 2, image_file_name: notepad }),
      row({ at: 3000, class_uid: 4001, net_direction: "outbound", dst_port: 443 }),
      row({ at: 3500, class_uid: 4001, net_direction: "outbound", dst_port: 8443 }),
      row({ at: 3600, class_uid: 4001, net_direction: "inbound", src_port: 8443 }),
      row({ at: 4000, image_file_name: notepad }),
      row({ at: 5000, class_uid: 3002, activity_id: 1 }),
    ];
    const r = classRates(rows, 0, 10_000, new Set([8443]));
    expect(r.t0).toBe(1000);
    expect(r.excluded).toBe(2);
    expect(r.all_classes.events).toBe(5);
    expect(r.all_classes.seconds).toBe(9);
    expect(r.class_1007.events).toBe(3);
    // An object lists integer-like keys first: the set of classes is what is asserted.
    expect(Object.keys(r.by_class).sort()).toEqual([
      "1007_activity_1",
      "1007_activity_2",
      "3002",
      "4001",
    ]);
    expect(r.by_class["4001"]?.events).toBe(1);
    expect(r.top_launches).toEqual([["notepad.exe", 2]]);
  });

  test("classRates with no rows starts the window at the fallback", () => {
    const r = classRates([], 500, 10_500, new Set());
    expect(r.t0).toBe(500);
    expect(r.all_classes.events).toBe(0);
  });

  test("both venues call the same functions", () => {
    const lab = source("lab-analyze.ts");
    for (const [file, fn] of [
      ["measure-61.test.ts", "stepArrivals"],
      ["measure-61.test.ts", "summarizeAgentLog"],
      ["measure-61.test.ts", "parseLogmanLost"],
      ["measure-r.test.ts", "classRates"],
      ["measure-r.test.ts", "summarizeAgentLog"],
    ] as const) {
      expect(source(file), `${file} uses ${fn}`).toMatch(new RegExp(`\\b${fn}\\(`));
      expect(lab, `lab-analyze.ts uses ${fn}`).toMatch(new RegExp(`\\b${fn}\\(`));
    }
  });
});

describe("P2.3: the agent's log and logman, read", () => {
  test("parseLogmanLost: the first line that names a loss, in English or Spanish", () => {
    expect(
      parseLogmanLost(
        "Name: CGAgent-KernelProcess\r\nBuffers Written: 10\r\nEvents Lost:   12\r\n",
      ),
    ).toEqual({ lines: ["Events Lost:   12"], lost: 12 });
    expect(parseLogmanLost("Nombre: CGAgent-KernelProcess\nEventos perdidos:  3\n")).toEqual({
      lines: ["Eventos perdidos:  3"],
      lost: 3,
    });
    expect(parseLogmanLost("Name: x\nBuffers Written: 10\n")).toEqual({ lines: [], lost: null });
  });

  test("parseLogmanLost: the losses of the agent's two sessions, or none when one was not read", () => {
    const reading = (...texts: string[]) =>
      SESSIONS.map((name, i) => `== ${name}\r\n${texts[i]}`).join("\r\n");
    expect(
      parseLogmanLost(reading("Buffers Lost:   12\r\nEvents Lost: 1", "Buffers Lost:   30")),
    ).toEqual({ lines: ["Buffers Lost:   12", "Events Lost: 1", "Buffers Lost:   30"], lost: 42 });
    expect(parseLogmanLost(reading("Buffers Lost: 12", "logman failed: Error"))).toEqual({
      lines: ["Buffers Lost: 12"],
      lost: null,
    });
  });

  test("the endpoint's instrument reads the agent's two sessions, by the harness's list", () => {
    expect(SESSIONS).toEqual(AGENT_ETW_SESSIONS);
    expect(SESSIONS).toHaveLength(2);
  });

  test("summarizeAgentLog: the id, the heartbeats, ETW's losses and the ring's drops", () => {
    const line = (level: string | null, message: string, fields: Record<string, unknown> = {}) =>
      JSON.stringify({
        timestamp: "2026-12-09T10:00:00.123456Z",
        ...(level === null ? {} : { level }),
        fields: { message, ...fields },
      });
    const text = [
      line("INFO", "enrollment response received", { agent_id: "a-1", expires_at: "x" }),
      line("INFO", "signed heartbeat sent", { events_count: 10 }),
      line("INFO", "signed heartbeat sent", { events_count: 5 }),
      line("WARN", "ETW reported lost events", { events_lost: 4 }),
      line("WARN", "captured events dropped", { events_dropped_total: 7 }),
      line("ERROR", "something failed"),
      "not json",
      line(null, "no level"),
      "",
    ].join("\n");
    const s = summarizeAgentLog(text);
    expect(s.agentId).toBe("a-1");
    expect(s.posts).toBe(2);
    expect(s.postedEvents).toBe(15);
    expect(s.levels).toEqual({ INFO: 3, WARN: 2, ERROR: 1, "?": 1 });
    expect(s.warnErrorMessages).toEqual({
      "ETW reported lost events": 1,
      "captured events dropped": 1,
      "something failed": 1,
    });
    expect(s.warnLines.map((w) => w.message)).toEqual([
      "ETW reported lost events",
      "captured events dropped",
      "something failed",
    ]);
    expect(s.lostEventLines).toHaveLength(1);
    expect(s.lostEventLines[0]?.fields.events_lost).toBe(4);
    expect(s.ringDropLines).toHaveLength(1);
    expect(s.ringDropLines[0]?.fields.events_dropped_total).toBe(7);
  });

  test("the endpoint's arguments", () => {
    expect(parseArgs(["61", "--out", "d"])).toMatchObject({ mode: "61", out: "d", dry: false });
    expect(parseArgs(["61", "--out", "d", "--dry", "--agent-id", "a"])).toMatchObject({
      dry: true,
      agentId: "a",
    });
    expect(parseArgs(["r", "--out", "d", "--minutes", "60"])).toMatchObject({
      mode: "r",
      minutes: 60,
    });
    expect(() => parseArgs(["r", "--out", "d"])).toThrow(/minutes/);
    expect(() => parseArgs(["r", "--out", "d", "--minutes", "0"])).toThrow(/minutes/);
    expect(() => parseArgs(["61"])).toThrow(/out/);
    expect(() => parseArgs(["62", "--out", "d"])).toThrow();
    expect(() => parseArgs(["61", "--out", "d", "--force"])).toThrow(/--force/);
  });

  test("the agent's id from its log: enrollment's, or the identity at a start", () => {
    const enrolled = JSON.stringify({
      fields: { message: "enrollment response received", agent_id: "a-1" },
    });
    const started = JSON.stringify({
      fields: { message: "agent identity ready", "agent.id": "a-2" },
    });
    expect(agentIdFrom([enrolled])).toBe("a-1");
    // The enrollment's line rotated away: a start's line still names the agent.
    expect(agentIdFrom(["not json", started])).toBe("a-2");
    expect(agentIdFrom([[enrolled, started].join("\n")])).toBe("a-2");
    expect(agentIdFrom(["", "{}"])).toBeNull();
    expect(summarizeAgentLog(started).agentId).toBe("a-2");
  });

  test("the log's files, oldest first, the active one last", () => {
    expect(
      logFiles(["agent.2.jsonl", "agent.jsonl", "other.txt", "agent.1.jsonl", "agent.9.jsonl"]),
    ).toEqual(["agent.2.jsonl", "agent.1.jsonl", "agent.jsonl"]);
  });

  test("the log's lines in the window, by their timestamp, to the millisecond", () => {
    const at = (iso: string) => JSON.stringify({ timestamp: iso, fields: { message: iso } });
    // The window is [from, to], both ends in; a timestamp's fraction is cut to milliseconds.
    const lines = selectLogLines(
      [
        [at("2026-12-09T09:59:59.999999Z"), at("2026-12-09T10:00:00.000001Z")].join("\n"),
        [
          at("2026-12-09T10:00:30.5Z"),
          "not json",
          at("2026-12-09T10:01:00.000999Z"),
          at("2026-12-09T10:01:00.001Z"),
        ].join("\n"),
      ],
      T0,
      T0 + 60_000,
    );
    expect(lines.map((l) => JSON.parse(l).fields.message)).toEqual([
      "2026-12-09T10:00:00.000001Z",
      "2026-12-09T10:00:30.5Z",
      "2026-12-09T10:01:00.000999Z",
    ]);
  });

  test("the server's ports from agent.toml's URLs alone", () => {
    const toml = [
      "[server]",
      'url = "https://cyberguard.cglab.internal:8443/v1/enroll"',
      'heartbeat_url = "https://cyberguard.cglab.internal:8444/v1/heartbeat"',
      'token = "secret-not-read"',
      "[other]",
      'url = "https://default-port.example/x"',
    ].join("\n");
    expect(serverPortsFromToml(toml)).toEqual([443, 8443, 8444]);
  });

  test("each refusal, from its probes, each probed only after the ones before it", () => {
    const calls: string[] = [];
    const probes = (elevated: boolean, sc: string | null, session: boolean) => ({
      elevated: () => {
        calls.push("elevated");
        return elevated;
      },
      scQuery: () => {
        calls.push("sc");
        return sc;
      },
      sessionOpen: () => {
        calls.push("session");
        return session;
      },
    });
    const running = "SERVICE_NAME: CyberGuardAgent\r\n        ESTADO   : 4  RUNNING\r\n";
    const stopped = "SERVICE_NAME: CyberGuardAgent\r\n        STATE   : 1  STOPPED\r\n";
    expect(refusalOf("linux", probes(true, running, true))).toBe("not a Windows endpoint");
    expect(calls).toEqual([]);
    expect(refusalOf("win32", probes(false, running, true))).toBe("not elevated");
    expect(calls).toEqual(["elevated"]);
    expect(refusalOf("win32", probes(true, null, true))).toMatch(/not installed/);
    expect(refusalOf("win32", probes(true, stopped, true))).toMatch(/not running/);
    calls.length = 0;
    expect(refusalOf("win32", probes(true, running, false))).toMatch(/session .* not open/);
    expect(calls).toEqual(["elevated", "sc", "session"]);
    expect(refusalOf("win32", probes(true, running, true))).toBeNull();
  });

  test("without elevation, the service and its session, the endpoint's part refuses", () => {
    const out = join(mkdtempSync(join(tmpdir(), "cg-lab-61-")), "run");
    const r = runNode([ENDPOINT, "61", "--out", out], 60_000);
    expect(r.status, r.stderr).toBe(3);
    expect(existsSync(join(out, "steps.jsonl"))).toBe(false);
  });
});

describe("P2.6 and P2.7: the dry mode and the record", () => {
  test("a dry #61 run: two short steps, the records, the hashes", { timeout: 90_000 }, () => {
    const base = mkdtempSync(join(tmpdir(), "cg-lab-dry-"));
    const logDir = join(base, "logs");
    mkdirSync(logDir);
    // A line stamped 5 s into the run, which lasts about 15 s, and one long before it.
    const during = new Date(Date.now() + 5000).toISOString();
    writeFileSync(
      join(logDir, "agent.jsonl"),
      [
        JSON.stringify({ timestamp: "2020-01-01T00:00:00Z", fields: { message: "old" } }),
        JSON.stringify({ timestamp: during, fields: { message: "this run's" } }),
      ].join("\n"),
    );
    const out = join(base, "run");
    const r = runNode([ENDPOINT, "61", "--dry", "--out", out, "--log-dir", logDir], 80_000);
    expect(r.status, r.stderr).toBe(0);

    const run = JSON.parse(readFileSync(join(out, "run.json"), "utf8"));
    expect(run.mode).toBe("61");
    expect(run.dry).toBe(true);
    expect(run.endMs).toBeGreaterThan(run.startMs);
    expect(run.node.version).toBe(process.version);
    expect(run.node.sha256).toMatch(/^[0-9a-f]{64}$/);
    for (const f of [
      "lab-endpoint.mjs",
      "ladder.json",
      "generators/proc-worker.cjs",
      "generators/tcp-server.cjs",
      "generators/tcp-worker.cjs",
    ]) {
      expect(run.files[f], f).toMatch(/^[0-9a-f]{64}$/);
    }

    const steps = readFileSync(join(out, "steps.jsonl"), "utf8")
      .split("\n")
      .filter((l) => l !== "")
      .map((l) => JSON.parse(l));
    expect(steps.map((s) => s.name)).toEqual(["dry_proc_10", "dry_tcp_100"]);
    for (const s of steps) {
      expect(s.endMs).toBeGreaterThan(s.startMs);
      expect(existsSync(join(out, s.logmanBefore))).toBe(true);
      expect(existsSync(join(out, s.logmanAfter))).toBe(true);
      expect(typeof s.made.processes).toBe("number");
      expect(typeof s.made.connections).toBe("number");
    }
    expect(steps[1].made.connections).toBeGreaterThan(0);
    if (process.platform === "win32") {
      expect(steps[0].made.processes).toBeGreaterThan(0);
    }

    const copied = readFileSync(join(out, "agent-log.jsonl"), "utf8");
    expect(copied).toContain("this run's");
    expect(copied).not.toContain('"old"');
  });

  test("a dry r run records its window", { timeout: 60_000 }, () => {
    const out = join(mkdtempSync(join(tmpdir(), "cg-lab-r-")), "run");
    const r = runNode([ENDPOINT, "r", "--dry", "--minutes", "0.05", "--out", out], 50_000);
    expect(r.status, r.stderr).toBe(0);
    const run = JSON.parse(readFileSync(join(out, "run.json"), "utf8"));
    expect(run.mode).toBe("r");
    expect(run.endMs - run.startMs).toBeGreaterThanOrEqual(3000);
  });

  test("an output folder in use is refused", () => {
    const out = mkdtempSync(join(tmpdir(), "cg-lab-used-"));
    writeFileSync(join(out, "run.json"), "{}");
    const r = runNode([ENDPOINT, "61", "--dry", "--out", out], 30_000);
    expect(r.status).toBe(2);
  });
});

describe("P2.4: the server's export", () => {
  test("it reads every class as the administrator, read-only, with no password in an argument", () => {
    const sh = source("lab-export.sh");
    // cg_api reads the rows of classes 1007, 4001 and 3002 alone, through its view's user
    // (SPEC-032 §Data contracts §7, SPEC-021 §Data contracts §7); the administrator reads every row.
    const users = readFileSync(
      fileURLToPath(
        new URL("../../../deploy/docker/clickhouse/initdb/10-users.sh", import.meta.url),
      ),
      "utf8",
    );
    expect(users).toMatch(
      /ROW POLICY [^;]* USING class_uid IN \(1007, 4001, 3002\) TO cg_api_view;/,
    );
    expect(users).toMatch(/ROW POLICY [^;]* USING 1 TO [^;]*cg_admin;/);
    // The administrator's name and password are the clickhouse container's environment.
    const compose = readFileSync(
      fileURLToPath(new URL("../../../deploy/docker/docker-compose.yml", import.meta.url)),
      "utf8",
    );
    expect(compose).toMatch(/CLICKHOUSE_USER: cg_admin/);
    expect(compose).toMatch(/CLICKHOUSE_PASSWORD: /);
    // The script's commands, its comments aside.
    const code = sh
      .split("\n")
      .filter((l) => !l.trimStart().startsWith("#"))
      .join("\n");
    expect(code).toMatch(/exec -T clickhouse clickhouse-client [^\n]*--readonly 1/);
    expect(code).not.toMatch(/cg_api|CLICKHOUSE_USER=|--user\b/);
    expect(sh).toContain("FINAL");
    expect(sh).toMatch(/agent_id = \{id:String\}/);
    // No password is passed: clickhouse-client reads it from the container's environment.
    expect(code).not.toMatch(/--password|PASSWORD/);
    // The file is named relative to its folder: a Windows shell may find WSL's bash.exe first,
    // which reads a Windows path's backslashes as escapes (debt 198).
    const bash = spawnSync("bash", ["-n", "lab-export.sh"], { cwd: BENCH, encoding: "utf8" });
    if (bash.error === undefined) {
      expect(bash.status, bash.stderr).toBe(0);
    }
  });
});

describe("P2.2 and P2.5: the lab's analysis of a run", () => {
  function fixtureRun(mode: "61" | "r") {
    const dir = mkdtempSync(join(tmpdir(), `cg-lab-analyze-${mode}-`));
    const run = {
      instrument: "lab-endpoint",
      mode,
      dry: false,
      startMs: T0,
      endMs: T0 + 60_000,
      host: { cpus: 8, total_memory_gb: 8 },
      node: { version: "v22.0.0", sha256: "0".repeat(64) },
      files: {},
      agent_id: null,
      server_ports: [8443, 8444],
      tcp_server: { pid: 1, port: 5555, accepted: 1 },
    };
    writeFileSync(join(dir, "run.json"), JSON.stringify(run));
    writeFileSync(
      join(dir, "agent-log.jsonl"),
      [
        JSON.stringify({
          timestamp: "2026-12-09T10:00:00Z",
          level: "INFO",
          fields: { message: "enrollment response received", agent_id: "a-1" },
        }),
        JSON.stringify({
          timestamp: "2026-12-09T10:00:30Z",
          level: "INFO",
          fields: { message: "signed heartbeat sent", events_count: 4 },
        }),
      ].join("\n"),
    );
    if (mode === "61") {
      writeFileSync(join(dir, "logman-01-before.txt"), "Events Lost: 5\n");
      writeFileSync(join(dir, "logman-01-after.txt"), "Events Lost: 6\n");
      const record = {
        name: "proc_25",
        procRate: 25,
        tcpRate: 0,
        startMs: T0,
        endMs: T0 + 60_000,
        procWorkers: [100],
        made: { processes: 1, procFailed: 0, connections: 0, tcpFailed: 0 },
        logmanBefore: "logman-01-before.txt",
        logmanAfter: "logman-01-after.txt",
      };
      writeFileSync(join(dir, "steps.jsonl"), `${JSON.stringify(record)}\n`);
    }
    return dir;
  }

  test("#61's run: the same step lines as measure_61's, the summary from the record", () => {
    const dir = fixtureRun("61");
    const rows = [
      row({ at: T0 + 1000, process_parent_pid: 100, process_uid: "u1" }),
      row({ at: T0 + 2000, activity_id: 2, process_uid: "u1" }),
    ];
    // The export's JSONEachRow: one object per line, numbers as ClickHouse writes them.
    const rowsText = rows.map((r) => JSON.stringify(r)).join("\n");
    const lines = analyzeRun61(dir, rowsText);
    const step = lines.find((l) => l.event === "measure_61_step");
    expect(step).toMatchObject({
      venue: "lab",
      name: "proc_25",
      arrived: { launches: 1, terminates: 1, connects: 0, accepts: 0, other_events: 0 },
      missing: 0,
      session_lost_in_step: 1,
    });
    const summary = lines.find((l) => l.event === "measure_61_summary");
    expect(summary).toMatchObject({
      venue: "lab",
      host_cpus: 8,
      agent_id: "a-1",
      posts_logged_by_agent: 1,
      events_logged_by_agent: 4,
      events_stored: 2,
    });
  });

  test("r's run: the per-class rates, the agent's connections to S counted apart", () => {
    const dir = fixtureRun("r");
    const rows = [
      row({ at: T0 + 1000 }),
      row({ at: T0 + 2000, class_uid: 4001, net_direction: "outbound", dst_port: 8444 }),
      row({ at: T0 + 3000, class_uid: 4001, net_direction: "outbound", dst_port: 443 }),
    ];
    const lines = analyzeRunR(dir, rows.map((r) => JSON.stringify(r)).join("\n"));
    const summary = lines.find((l) => l.event === "measure_r_summary");
    expect(summary).toMatchObject({
      venue: "lab",
      agent_id: "a-1",
      events_stored: 3,
      server_connection_events: 1,
    });
    expect((summary?.all_classes as { events: number }).events).toBe(2);
    expect(lines.some((l) => l.event === "measure_r_top_launches")).toBe(true);
  });

  test("r's run: a server port web traffic shares is not set apart, and the result says so", () => {
    const dir = fixtureRun("r");
    const run = JSON.parse(readFileSync(join(dir, "run.json"), "utf8"));
    writeFileSync(join(dir, "run.json"), JSON.stringify({ ...run, server_ports: [443, 8443] }));
    const rows = [
      row({ at: T0 + 1000, class_uid: 4001, net_direction: "outbound", dst_port: 443 }),
      row({ at: T0 + 2000, class_uid: 4001, net_direction: "outbound", dst_port: 8443 }),
    ];
    const [summary] = analyzeRunR(dir, rows.map((r) => JSON.stringify(r)).join("\n"));
    expect(summary).toMatchObject({
      server_ports_set_apart: [8443],
      server_ports_not_set_apart: [443],
      server_connection_events: 1,
    });
    expect((summary?.all_classes as { events: number }).events).toBe(1);
  });

  test("node.exe's SHA-256 is read against SHASUMS256.txt", () => {
    const sha = "ab".repeat(32);
    const shasums = [
      `${"cd".repeat(32)}  node-v22.0.0-win-x64.zip`,
      `${sha.toUpperCase()}  win-x64/node.exe`,
    ].join("\n");
    expect(nodeListedAs(shasums, sha)).toBe("win-x64/node.exe");
    expect(nodeListedAs(shasums, "ef".repeat(32))).toBeNull();
    const dir = fixtureRun("r");
    const [unread] = analyzeRunR(dir, "");
    expect(unread?.node_sha256_listed).toBeNull();
    const [missing] = analyzeRunR(dir, "", { nodeShasums: shasums });
    expect(missing?.node_sha256_listed).toBe(false);
    const run = JSON.parse(readFileSync(join(dir, "run.json"), "utf8"));
    writeFileSync(
      join(dir, "run.json"),
      JSON.stringify({ ...run, node: { version: "v22.0.0", sha256: sha } }),
    );
    const [listed] = analyzeRunR(dir, "", { nodeShasums: shasums });
    expect(listed?.node_sha256_listed).toBe("win-x64/node.exe");
  });

  test("rows written with quoted numbers are read as numbers", () => {
    const dir = fixtureRun("61");
    const quoted = JSON.stringify({
      ...row({ at: T0 + 1000, process_parent_pid: 100, process_uid: "u1" }),
      class_uid: "1007",
      activity_id: "1",
      process_parent_pid: "100",
    });
    const lines = analyzeRun61(dir, quoted);
    const step = lines.find((l) => l.event === "measure_61_step");
    expect((step?.arrived as { launches: number }).launches).toBe(1);
  });
});
