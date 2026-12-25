import type pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, inject, test, vi } from "vitest";
import type { NotifyMessage } from "../src/notify/index.js";
import { notifySilenceSummary } from "../src/notify/summary.js";
import { type RuntimePostgres, startRuntimePostgres } from "./helpers/runtime-postgres.js";
import {
  type AgentFixture,
  type DatabaseClock,
  type SentNotices,
  bothChannels,
  builtInAlerts,
  databaseClock,
  emptied,
  insertAgent,
  insertAgents,
  minutes,
  scanHarness,
  silentFor,
} from "./helpers/silence.js";

// silent_ac_014 — SPEC-036 Amendment 2026-12-25 §4: the daily summary, which tells of the silences
// that raise nothing. The scans run as ingest's runtime role, on the bundle's Postgres, whose clock
// the test sets: what is due is judged by the database's time of day.

const HOUR = minutes(60);
const DAY = 24 * HOUR;
/** Six in the morning, UTC, of the day most tests start in, with the microseconds a clock has. */
const SIX = "2027-01-12T06:00:00.123456Z";

let stack: RuntimePostgres;
let clock: DatabaseClock;
/** As the runtime role. */
let runtime: pg.Pool;
let owner: pg.Pool;

beforeAll(async () => {
  stack = await startRuntimePostgres(inject("ingestConfig"));
  clock = await databaseClock(stack.superPool);
  runtime = clock.through(stack.runtime.INGEST_PG_URL);
  owner = clock.through(stack.owner.INGEST_PG_URL);
}, 240_000);
beforeEach(async () => {
  await emptied(owner);
  await clock.set(SIX);
});
afterAll(async () => {
  await runtime?.end();
  await owner?.end();
  await stack?.stop();
});

/** A workstation that said nothing, `ago` seconds before: a line of the first part from an hour on. */
const laptop = (ago: number, more: Partial<AgentFixture> = {}): AgentFixture => ({
  ago,
  kind: "workstation",
  hostname: "LAPTOP",
  ...more,
});

/** `seconds` before 06:00 UTC of the first day, as a line writes it. */
const at = (seconds: number): string =>
  `${new Date(Date.parse(SIX) - seconds * 1000).toISOString().slice(0, 16).replace("T", " ")} UTC`;

const isSummary = (message: NotifyMessage): boolean =>
  message.subject.startsWith("[CyberGuard] Daily summary");
const summariesOf = (sent: SentNotices): NotifyMessage[] => sent.emails.filter(isSummary);
/** The lines of an email's computers. */
const linesOf = (message: NotifyMessage | undefined): string[] =>
  (message?.text ?? "").split("\n").filter((line) => line.startsWith("- "));
/** The agents whose silence an email lists, in its order. */
const listedIn = (message: NotifyMessage | undefined): string[] =>
  linesOf(message).map((line) => /, agent ([0-9a-f-]{36}), since /.exec(line)?.[1] ?? line);

/** One scan of a process of its own, without errors, and what it sent. */
async function scan(sent: SentNotices = bothChannels()): Promise<SentNotices> {
  const h = scanHarness(runtime, { notify: sent.notify });
  await h.scan();
  expect(h.lines.filter((l) => l.level !== "info")).toEqual([]);
  return sent;
}

/** The summaries' record, without their times but for whether they are there. */
async function records(): Promise<Record<string, unknown>[]> {
  const r = await owner.query<Record<string, unknown>>(
    `SELECT org_id, day::text AS day, outcome, outcome_at IS NOT NULL AS ended
       FROM silence_summaries ORDER BY org_id, day`,
  );
  return r.rows;
}
const record = (outcome: string | null, day = "2027-01-12", org = "default") => ({
  org_id: org,
  day,
  outcome,
  ended: outcome !== null,
});

/** How many silences are marked as listed, in any part. */
async function marked(): Promise<number> {
  const r = await owner.query<{ n: number }>(
    `SELECT COALESCE(sum(num_nonnulls(summary_silent_since, summary_announced_since,
                                      summary_unheard_since)), 0)::int AS n FROM agents`,
  );
  return r.rows[0]?.n ?? 0;
}

const refused = Object.assign(new Error("550 no such mailbox: soc-team@cyberguard.test"), {
  code: "EENVELOPE",
  responseCode: 550,
});

describe("silent_ac_014 — what it lists", () => {
  test("the three parts, in one email after the alerts' own, which the webhook does not carry", async () => {
    const limits: number[] = [];
    const sent = bothChannels({ limits });
    const [quiet, unmarked, unsaid, server, desk, week, stopped, long, silentServer] =
      await insertAgents(owner, [
        laptop(HOUR, { hostname: "LAPTOP-01" }),
        laptop(3 * HOUR, { kind: "server", alwaysOn: false, hostname: "srv-lab" }),
        laptop(2 * HOUR, { kind: null, hostname: "OLD-AGENT" }),
        { ago: HOUR, leaving: "shutdown", hostname: "SRV-SQL" },
        laptop(5 * HOUR, { alwaysOn: true, leaving: "suspend", hostname: "DESK-7" }),
        laptop(8 * DAY, { leaving: "shutdown", hostname: "LAPTOP-08" }),
        laptop(9 * DAY, { leaving: "stop", hostname: "LAPTOP-09" }),
        laptop(7 * DAY, { hostname: "LAPTOP-10" }),
        // A server that said nothing has an alert, and is here from its seventh day alone.
        { ago: 2 * HOUR, hostname: "SRV-WEB" },
        // Not yet an hour; a goodbye of a computer that is not always on; revoked; never heard.
        laptop(HOUR - 1),
        { ago: HOUR - 1, leaving: "suspend" },
        laptop(2 * HOUR, { leaving: "shutdown" }),
        laptop(7 * DAY - 1, { leaving: "suspend" }),
        laptop(8 * DAY, { revoked: true }),
        laptop(0, { ago: null }),
      ]);
    await scan(sent);

    const raised = (await builtInAlerts(owner)).map((a) => a.agent_id);
    expect(raised.sort()).toEqual([stopped, silentServer].sort());
    // The alerts' notices left first.
    expect(sent.emails.map(isSummary)).toEqual([false, false, true]);
    expect(sent.posts).toHaveLength(2);
    expect(JSON.stringify(sent.posts)).not.toContain("LAPTOP");
    expect(limits).toEqual([15_000, 15_000, 15_000]);

    expect(sent.emails[2]).toEqual({
      from: "soc-noreply@cyberguard.test",
      to: "soc-team@cyberguard.test",
      subject: "[CyberGuard] Daily summary of silent computers, 2027-01-12",
      text: [
        "Computers whose agent is not reporting. Each silence is listed once in each part.",
        "",
        "Org: default",
        "",
        "Silent for an hour or more without a goodbye, and not always on:",
        `- LAPTOP-01, agent ${quiet}, since ${at(HOUR)}, said nothing`,
        `- OLD-AGENT, agent ${unsaid}, since ${at(2 * HOUR)}, said nothing`,
        `- srv-lab, agent ${unmarked}, since ${at(3 * HOUR)}, said nothing`,
        `- LAPTOP-10, agent ${long}, since ${at(7 * DAY)}, said nothing`,
        "",
        "Always on, shut down or asleep for an hour or more:",
        `- SRV-SQL, agent ${server}, since ${at(HOUR)}, said it was shutting down`,
        `- DESK-7, agent ${desk}, since ${at(5 * HOUR)}, said it was going to sleep`,
        "",
        "Not heard from for 7 days or more:",
        `- LAPTOP-10, agent ${long}, since ${at(7 * DAY)}, said nothing`,
        `- LAPTOP-08, agent ${week}, since ${at(8 * DAY)}, said it was shutting down`,
        `- LAPTOP-09, agent ${stopped}, since ${at(9 * DAY)}, said that it was stopping`,
      ].join("\n"),
    });
    expect(await records()).toEqual([record("sent")]);
  });

  test("each silence once in each part, and the summary says how many older ones go on", async () => {
    const ids = await insertAgents(owner, [
      laptop(2 * HOUR),
      laptop(3 * HOUR),
      { ago: 4 * HOUR, leaving: "shutdown", hostname: "SRV-1" },
      laptop(6 * DAY + HOUR, { leaving: "suspend" }),
    ]);
    expect(listedIn(summariesOf(await scan())[0])).toEqual(ids.slice(0, 3));

    // The rest of the day, whoever scans; and the next day, when those three still go on.
    for (const later of ["2027-01-12T06:01:00Z", "2027-01-12T23:59:59Z", "2027-01-13T05:59:00Z"]) {
      await clock.set(later);
      expect((await scan()).emails, later).toEqual([]);
    }
    await clock.set("2027-01-13T06:00:00Z");
    // One that reached its seventh day, and one new silence of an agent listed before.
    await silentFor(owner, ids[1] as string, 2 * HOUR);
    const [second] = summariesOf(await scan());
    expect(listedIn(second)).toEqual([ids[1], ids[3]]);
    expect(second?.text.split("\n").slice(4)).toEqual([
      "Silent for an hour or more without a goodbye, and not always on:",
      expect.stringMatching(
        `^- LAPTOP, agent ${ids[1]}, since 2027-01-13 04:00 UTC, said nothing$`,
      ),
      "Listed in an earlier summary and still going on: 1",
      "",
      "Always on, shut down or asleep for an hour or more:",
      "Listed in an earlier summary and still going on: 1",
      "",
      "Not heard from for 7 days or more:",
      expect.stringContaining(`agent ${ids[3]}`),
    ]);

    // Nothing new: no email, though four silences go on.
    await clock.set("2027-01-14T06:00:00Z");
    expect((await scan()).emails).toEqual([]);
    expect(await records()).toEqual([
      record("sent"),
      record("sent", "2027-01-13"),
      record("nothing", "2027-01-14"),
    ]);
  });

  test("a silence of the first part is listed again when it reaches the third", async () => {
    const agentId = await insertAgent(owner, laptop(6 * DAY + HOUR));
    expect(listedIn(summariesOf(await scan())[0])).toEqual([agentId]);
    await clock.set("2027-01-13T06:00:00Z");
    const [second] = summariesOf(await scan());
    expect(listedIn(second)).toEqual([agentId]);
    expect(second?.text).toContain("Not heard from for 7 days or more:\n- LAPTOP, agent");
    await clock.set("2027-01-14T06:00:00Z");
    expect((await scan()).emails).toEqual([]);
  });

  test("one that raised an alert, for what was detected before it, is in the first part too", async () => {
    const agentId = await insertAgent(owner, laptop(HOUR));
    await owner.query(
      `INSERT INTO alerts (alert_id, agent_id, title, severity_id, cg_detection_source, rule_id,
         source_events, heuristic_score, final_score, dedup_key, event_time)
       SELECT gen_random_uuid(), agent_id, 't', 3, 'rule', 'rule.x', ARRAY[gen_random_uuid()], 0.6,
              0.6, 'k', last_seen - interval '10 minutes' FROM agents WHERE agent_id = $1`,
      [agentId],
    );
    const sent = await scan();
    expect((await builtInAlerts(owner)).map((a) => a.agent_id)).toEqual([agentId]);
    const [summary] = summariesOf(sent);
    expect(listedIn(summary)).toEqual([agentId]);
    expect(summary?.text).toContain("Silent for an hour or more without a goodbye");
  });

  test("nothing to list: no email, and the org is not looked at again that day", async () => {
    await insertAgents(owner, [laptop(60), laptop(2 * HOUR, { leaving: "suspend" })]);
    const quiet = await insertAgent(owner, laptop(HOUR - 60));
    expect((await scan()).emails).toEqual([]);
    expect(await records()).toEqual([record("nothing")]);
    await clock.set("2027-01-12T07:00:00Z");
    expect((await scan()).emails).toEqual([]);
    await clock.set("2027-01-13T06:00:00Z");
    expect(listedIn(summariesOf(await scan())[0])).toContain(quiet);
  });

  test("the 51st line is counted, not marked, and is the next day's", async () => {
    // 31 seconds apart: no 5 of them fell silent together.
    const ids = await insertAgents(
      owner,
      Array.from({ length: 51 }, (_, i) => laptop(2 * HOUR + i * 31)),
    );
    const [first] = summariesOf(await scan());
    expect(listedIn(first)).toEqual(ids.slice(0, 50));
    expect(first?.text.endsWith("\nNot listed here, for the next summary: 1")).toBe(true);
    expect(await marked()).toBe(50);

    await clock.set("2027-01-13T06:00:00Z");
    const [second] = summariesOf(await scan());
    expect(listedIn(second)).toEqual([ids[50]]);
    expect(second?.text.endsWith("\nListed in an earlier summary and still going on: 50")).toBe(
      true,
    );
  });

  test("an org's email holds its own computers alone, and one org's failure is its own", async () => {
    const [a, b, c] = await insertAgents(owner, [
      laptop(2 * HOUR, { orgId: "org-a", hostname: "A-1" }),
      laptop(2 * HOUR, { orgId: "org-b", hostname: "B-1" }),
      laptop(60, { orgId: "org-c" }),
    ]);
    const sent = bothChannels({
      onSend: async (message) => {
        if (message.text.includes("Org: org-a")) throw refused;
      },
    });
    await scan(sent);
    expect(summariesOf(sent).map((m) => [m.text.split("\n")[2], ...listedIn(m)])).toEqual([
      ["Org: org-b", b],
    ]);
    expect(sent.failures).toEqual([{ channel: "email", code: "EENVELOPE 550", org_id: "org-a" }]);
    expect(await records()).toEqual([
      record("failed", "2027-01-12", "org-a"),
      record("sent", "2027-01-12", "org-b"),
      record("nothing", "2027-01-12", "org-c"),
    ]);
    await clock.set("2027-01-13T06:00:00Z");
    await silentFor(owner, c as string, 60);
    expect(summariesOf(await scan()).flatMap(listedIn)).toEqual([a]);
  });
});

describe("silent_ac_014 — the names", () => {
  const code = (...points: number[]) => String.fromCodePoint(...points);
  const REPLACED = code(0xfffd);
  const EMOJI = code(0x1f5a5);

  test.each<[string, string, string]>([
    [
      "a line break",
      `PC-1${code(13, 10)}- FORGED${code(0x2028)}x`,
      `PC-1${REPLACED.repeat(2)}- FORGED${REPLACED}x`,
    ],
    ["300 characters", "N".repeat(300), "N".repeat(64)],
    ["a bidirectional control", `PC${code(0x202e)}1${code(0x2066)}2`, `PC${REPLACED}1${REPLACED}2`],
    [
      "controls, a character of no width and a space that is not one",
      `a${code(27)}b${code(9)}c${code(0x200b)}d${code(0x7f)}e${code(0x85)}f${code(0xa0)}g${code(0xfeff)}h${code(0x3164)}`,
      `a${REPLACED}b${REPLACED}c${REPLACED}d${REPLACED}e${REPLACED}f${REPLACED}g${REPLACED}h${REPLACED}`,
    ],
    ["other alphabets", "Contabilité-東京 1", "Contabilité-東京 1"],
    ["a pair of surrogates at the cut", `${"N".repeat(63)}${EMOJI}x`, `${"N".repeat(63)}${EMOJI}`],
    ["nothing but spaces", "   ", "(no name)"],
    // What a mail program would show as a link is written so that it does not.
    ["a full name", "srv1.corp.example", "srv1[.]corp[.]example"],
    [
      "a web address",
      "https://sign-in.example/a",
      `https${REPLACED}${REPLACED}${REPLACED}sign-in[.]example${REPLACED}a`,
    ],
    ["a mail address", "help@corp.example", `help${REPLACED}corp[.]example`],
    ["a share", `${code(92)}${code(92)}srv${code(92)}a`, `${REPLACED}${REPLACED}srv${REPLACED}a`],
  ])("%s", async (_, hostname, shown) => {
    const agentId = await insertAgent(owner, laptop(2 * HOUR, { hostname }));
    const [summary] = summariesOf(await scan());
    expect(linesOf(summary)).toEqual([
      `- ${shown}, agent ${agentId}, since ${at(2 * HOUR)}, said nothing`,
    ]);
    // The subject holds no name.
    expect(summary?.subject).toBe("[CyberGuard] Daily summary of silent computers, 2027-01-12");
  });

  test("an agent that never sent one", async () => {
    await insertAgent(owner, laptop(2 * HOUR, { hostname: undefined }));
    expect(linesOf(summariesOf(await scan())[0])).toEqual([
      expect.stringMatching(/^- \(no name\), agent /),
    ]);
  });

  // Postgres holds none: the function that writes the email does not rely on it.
  test("an unpaired surrogate", async () => {
    const sent = bothChannels();
    const accepted = await notifySilenceSummary(sent.notify, {
      orgId: "default",
      day: "2027-01-12",
      sections: [
        {
          part: "silent",
          lines: [
            {
              agentId: "0192f0c4-7e1a-7c3d-9d2e-1234567890ab",
              hostname: `PC${String.fromCharCode(0xd83d)}-${String.fromCharCode(0xdc00)}`,
              since: "2027-01-12T04:00:00.123456Z",
              leaving: null,
            },
          ],
          more: 0,
          older: 0,
        },
      ],
    });
    expect(accepted).toBe(true);
    expect(linesOf(sent.emails[0])).toEqual([
      `- PC${REPLACED}-${REPLACED}, agent 0192f0c4-7e1a-7c3d-9d2e-1234567890ab, since 2027-01-12 04:00 UTC, said nothing`,
    ]);
  });
});

describe("silent_ac_014 — when, and once", () => {
  test("not at 05:59 UTC, and at 06:00 UTC, by the database's clock", async () => {
    await clock.set("2027-01-12T05:59:59.999999Z");
    const agentId = await insertAgent(owner, laptop(2 * HOUR));
    expect((await scan()).emails).toEqual([]);
    expect(await records()).toEqual([]);
    await clock.set("2027-01-12T06:00:00Z");
    expect(listedIn(summariesOf(await scan())[0])).toEqual([agentId]);
  });

  test("at the first scan after it, however late, and not after midnight", async () => {
    await insertAgent(owner, laptop(2 * HOUR));
    await clock.set("2027-01-13T00:00:00Z");
    expect((await scan()).emails).toEqual([]);
    await clock.set("2027-01-13T21:30:00Z");
    expect(summariesOf(await scan())).toHaveLength(1);
    expect(await records()).toEqual([record("sent", "2027-01-13")]);
  });

  test("not before ingest has heard agents for 15 minutes, which look silent after an outage", async () => {
    const agentId = await insertAgent(owner, laptop(2 * HOUR));
    const sent = bothChannels();
    const h = scanHarness(runtime, { notify: sent.notify, healthyMs: 15 * 60_000 - 1 });
    await h.scan();
    expect(sent.emails).toEqual([]);
    expect(await records()).toEqual([]);
    h.clock.mono += 1;
    await h.scan();
    expect(listedIn(summariesOf(sent)[0])).toEqual([agentId]);
  });

  test("a send refused is logged, not tried again that day, and the next day's has the same lines", async () => {
    const ids = await insertAgents(owner, [
      laptop(2 * HOUR),
      { ago: 3 * HOUR, leaving: "shutdown", hostname: "SRV-1" },
      laptop(8 * DAY, { leaving: "shutdown" }),
    ]);
    const sent = bothChannels({ throwOnSend: refused });
    const h = scanHarness(runtime, { notify: sent.notify });
    await h.scan();
    // Its code and the org: neither the recipient, which the error quotes, nor a computer's name.
    expect(sent.failures).toEqual([{ channel: "email", code: "EENVELOPE 550", org_id: "default" }]);
    expect(await records()).toEqual([record("failed")]);
    expect(await marked()).toBe(0);
    // A send refused is not a failed scan.
    expect(h.lines).toEqual([]);
    expect(h.health.healthyMs()).toBe(3_600_000);

    await clock.set("2027-01-12T07:00:00Z");
    expect((await scan()).emails).toEqual([]);
    await clock.set("2027-01-13T06:00:00Z");
    expect(listedIn(summariesOf(await scan())[0])).toEqual(ids);
    expect(await marked()).toBe(3);
  });

  test("the row is written before the send, its outcome and the marks after it", async () => {
    await insertAgent(owner, laptop(2 * HOUR));
    let during: unknown[] = [];
    await scan(
      bothChannels({
        onSend: async () => {
          during = [await records(), await marked()];
        },
      }),
    );
    expect(during).toEqual([[record(null)], 0]);
    expect([await records(), await marked()]).toEqual([[record("sent")], 1]);
  });

  test("an ingest that dies before its send sent nothing: the next one waits for the next day", async () => {
    const agentId = await insertAgent(owner, laptop(2 * HOUR));
    // Its send never ends, and neither does its scan.
    const dead = scanHarness(runtime, { notify: bothChannels({ hang: true }).notify });
    void dead.scan();
    await vi.waitFor(async () => expect(await records()).toEqual([record(null)]));
    expect((await scan()).emails).toEqual([]);
    await clock.set("2027-01-13T06:00:00Z");
    expect(listedIn(summariesOf(await scan())[0])).toEqual([agentId]);
  });

  test("two ingests that scan at once send one email for each org", async () => {
    const orgs = ["org-a", "org-b", "org-c", "org-d"];
    await insertAgents(
      owner,
      orgs.map((orgId) => laptop(2 * HOUR, { orgId })),
    );
    const sent = bothChannels();
    await Promise.all([scan(sent), scan(sent), scan(sent)]);
    expect(
      summariesOf(sent)
        .map((m) => m.text.split("\n")[2])
        .sort(),
    ).toEqual(orgs.map((org) => `Org: ${org}`));
    expect(await marked()).toBe(4);
  });

  test("an agent that came back during the send and fell silent again is a new silence", async () => {
    const agentId = await insertAgent(owner, laptop(2 * HOUR));
    await scan(bothChannels({ onSend: async () => silentFor(owner, agentId, 0) }));
    await clock.set("2027-01-13T06:00:00Z");
    expect(listedIn(summariesOf(await scan())[0])).toEqual([agentId]);
  });

  test("without the email set there is no summary, and one set later that day sends it", async () => {
    await insertAgent(owner, laptop(2 * HOUR));
    const sent = bothChannels();
    const { email: _, ...webhookAlone } = sent.notify;
    for (const options of [{}, { notify: webhookAlone }]) {
      const h = scanHarness(runtime, options);
      await h.scan();
      expect(h.lines).toEqual([]);
    }
    expect([sent.posts, await records()]).toEqual([[], []]);
    await scan(sent);
    expect(summariesOf(sent)).toHaveLength(1);
    expect(sent.posts).toEqual([]);
  });
});

describe("silent_ac_014 — never in the way of an alert", () => {
  test("a summary the database refuses is logged, raises all the same, and is tried again", async () => {
    const [silent, quiet] = await insertAgents(owner, [{ ago: minutes(16) }, laptop(2 * HOUR)]);
    await owner.query("REVOKE INSERT ON silence_summaries FROM cg_ingest");
    const sent = bothChannels();
    const h = scanHarness(runtime, { notify: sent.notify });
    try {
      await h.scan();
    } finally {
      await owner.query("GRANT INSERT ON silence_summaries TO cg_ingest");
    }
    expect((await builtInAlerts(owner)).map((a) => a.agent_id)).toEqual([silent]);
    expect(sent.emails.map(isSummary)).toEqual([false]);
    expect(h.lines).toEqual([
      {
        level: "error",
        event: "silence_scan_failed",
        fields: { step: "summary", code: "42501" },
      },
    ]);
    expect(h.health.healthyMs()).toBe(3_600_000);
    await h.scan();
    expect(listedIn(summariesOf(sent)[0])).toEqual([quiet]);
  });

  test("a relay that does not answer holds a scan back for one send, not one for each org", async () => {
    await insertAgents(
      owner,
      Array.from({ length: 6 }, (_, i) => laptop(2 * HOUR, { orgId: `org-${i}` })),
    );
    const sent = bothChannels();
    const tried: string[] = [];
    const h = scanHarness(runtime, {
      notify: {
        ...sent.notify,
        sendLimitMs: 300,
        email: {
          from: "a@cyberguard.test",
          recipient: "b@cyberguard.test",
          mailer: {
            sendMail: async (message, timeoutMs) => {
              tried.push(message.text.split("\n")[2] as string);
              await new Promise((resolve) => setTimeout(resolve, timeoutMs));
              throw Object.assign(new Error("timed out"), { code: "ESENDLIMIT" });
            },
          },
        },
      },
    });
    await h.scan();
    expect(tried).toEqual(["Org: org-0"]);
    // The other orgs' wait for the scans after it, each after what that scan raises.
    for (let i = 0; i < 5; i++) await h.scan();
    expect(tried).toEqual(Array.from({ length: 6 }, (_, i) => `Org: org-${i}`));
    expect((await records()).map((r) => r.outcome)).toEqual(Array(6).fill("failed"));
  });

  test("a stop ends it with the send in flight", async () => {
    await insertAgents(
      owner,
      ["org-a", "org-b"].map((orgId) => laptop(2 * HOUR, { orgId })),
    );
    let stopping = false;
    const sent = bothChannels({
      onSend: async () => {
        stopping = true;
      },
    });
    const h = scanHarness(runtime, { notify: sent.notify });
    await h.scan(() => stopping);
    expect(summariesOf(sent)).toHaveLength(1);
    expect(await records()).toEqual([record("sent", "2027-01-12", "org-a")]);
    // The next start sends the other org's.
    await scan(sent);
    expect(summariesOf(sent).map((m) => m.text.split("\n")[2])).toEqual([
      "Org: org-a",
      "Org: org-b",
    ]);
  });
});
