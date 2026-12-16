// The load of the sizing note's #25 and #35 measurements (docs/product/sizing-note.md): the
// POSTs of N simulated agents, inserted into ClickHouse as the heartbeat route inserts them
// (one `heartbeats` row and one `cges_events` insert per POST, `arrived_at` left to its default,
// services/ingest/src/routes/heartbeat.ts), with the canaries and the firing fraction f.
//
// A child process of detect-sizing.ts, so that its work stays off the driver's event loop. Its
// input is the path of a JSON file (LoadSpec); its output, JSON lines on stdout.
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { createClient } from "@clickhouse/client";

export interface LoadSpec {
  chUrl: string;
  chUser: string;
  chPassword: string;
  chDb: string;
  orgId: string;
  agentIds: string[];
  /** Each agent's long-lived parents' pids, which the history launched (detect-sizing.ts). */
  parentPids: number[][];
  /** Per-endpoint mean rates at this step, events a second. */
  rates: { launch: number; terminate: number; network: number; logon: number };
  /** The fraction of Launch rows that fire a rule with a dedup_key of their own. */
  f: number;
  durationMs: number;
  /** A canary pair every this many ms; 0 for none. */
  canaryEveryMs: number;
  /** "post": one insert per simulated POST, as the route; "second": one insert a second. */
  insert: "post" | "second";
  seed: number;
  /**
   * SPEC-034 corr_ac_012: an L1 burst and an N6 sweep, each a canary of its own, every this many
   * ms; 0 or absent for none.
   */
  correlationCanaryEveryMs?: number;
  /**
   * SPEC-034 corr_ac_012: the logons are network logons (type 3) from the endpoint's own private
   * address, a share of them wrong passwords, so that the correlation rules over logons have ends
   * in every batch; absent or false, the service logons of SYSTEM, with no address.
   */
  networkLogons?: boolean;
  /** SPEC-034 corr_ac_012: the share of connections to a private address (N6's ends); 0 by default. */
  privateShare?: number;
}

/** The share of network logons that fail on a wrong password (`networkLogons`). */
const WRONG_PASSWORD_SHARE = 0.08;
/** The accounts an endpoint's network logons name: three, fewer than any correlation counts. */
const LOGON_ACCOUNTS = [
  ["svc-backup", "S-1-5-21-1000000001-2000000002-3000000003-1101"],
  ["alice", "S-1-5-21-1000000001-2000000002-3000000003-1102"],
  ["bob", "S-1-5-21-1000000001-2000000002-3000000003-1103"],
] as const;

/** The agent's batch latency (MAX_BATCH_LATENCY, agent/cg-agent/src/delivery.rs). */
const BATCH_MS = 5000;
/** The agent's heartbeat interval at its production default (agent/cg-agent/src/config.rs). */
const HEARTBEAT_MS = 30_000;
const TICK_MS = 100;
const REPORT_MS = 10_000;
const MAX_IN_FLIGHT = 64;

const IMAGES = [
  "C:\\Windows\\System32\\svchost.exe",
  "C:\\Windows\\System32\\conhost.exe",
  "C:\\Windows\\System32\\RuntimeBroker.exe",
  "C:\\Windows\\System32\\backgroundTaskHost.exe",
  "C:\\Windows\\System32\\SearchProtocolHost.exe",
  "C:\\Windows\\System32\\WerFault.exe",
  "C:\\Windows\\System32\\taskhostw.exe",
  "C:\\Windows\\System32\\dllhost.exe",
  "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
  "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
  "C:\\Windows\\System32\\cmd.exe",
  "C:\\Windows\\System32\\git.exe",
];
const WINWORD = "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE";
const POWERSHELL = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";

/** mulberry32: a seeded generator, so that a run's load can be drawn again. */
function prng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** A Poisson draw (Knuth), for the small means of one agent's batch. */
function poisson(rand: () => number, mean: number): number {
  if (mean <= 0) return 0;
  const limit = Math.exp(-mean);
  let k = 0;
  let p = 1;
  do {
    k += 1;
    p *= rand();
  } while (p > limit);
  return k - 1;
}

/** `ms` as ClickHouse prints a DateTime64(9): `YYYY-MM-DD hh:mm:ss.fffffffff`, UTC. */
function chTime(ms: number): string {
  const iso = new Date(ms).toISOString();
  return `${iso.slice(0, 10)} ${iso.slice(11, 23)}000000`;
}

function basename(path: string): string {
  return path.slice(path.lastIndexOf("\\") + 1);
}

type Row = Record<string, string | number | null>;

interface Live {
  pid: number;
  uid: string;
  image: string;
}

interface Agent {
  id: string;
  nextPostAt: number;
  lastPostAt: number;
  sequence: number;
  /** The agent's long-lived parents, explorer.exe and the services' hosts. */
  parents: number[];
  live: Live[];
  /** The private address its network logons come from (`networkLogons`). */
  logonSource: string;
}

function quantiles(values: number[]): { n: number; p50: number; p95: number; max: number } {
  const s = [...values].sort((a, b) => a - b);
  const at = (q: number) => s[Math.min(s.length - 1, Math.floor(q * s.length))] ?? 0;
  return { n: s.length, p50: at(0.5), p95: at(0.95), max: s[s.length - 1] ?? 0 };
}

function emit(type: string, fields: Record<string, unknown>): void {
  process.stdout.write(`${JSON.stringify({ type, ...fields })}\n`);
}

async function main(): Promise<void> {
  const specPath = process.argv[2];
  if (specPath === undefined) throw new Error("usage: detect-load.ts <spec.json>");
  const spec = JSON.parse(readFileSync(specPath, "utf8")) as LoadSpec;
  const rand = prng(spec.seed);
  const ch = createClient({
    url: spec.chUrl,
    username: spec.chUser,
    password: spec.chPassword,
    database: spec.chDb,
    max_open_connections: MAX_IN_FLIGHT,
    request_timeout: 60_000,
  });

  const start = Date.now();
  const end = start + spec.durationMs;
  const agents: Agent[] = spec.agentIds.map((id, i) => ({
    id,
    nextPostAt: start + Math.floor(rand() * BATCH_MS),
    lastPostAt: start,
    sequence: 0,
    parents: spec.parentPids[i] ?? [4],
    live: [],
    logonSource: `10.200.${(i >> 8) & 255}.${i & 255}`,
  }));
  const parentOf = (agent: Agent) =>
    agent.parents[Math.floor(rand() * agent.parents.length)] ?? agent.parents[0] ?? 4;

  const pidOf = () => 4 * (1 + Math.floor(rand() * 65_000));
  const launch = (agent: Agent, at: number, image: string, parentPid: number, name?: string) => {
    const pid = pidOf();
    const uid = `${pid}-${at}`;
    const time = chTime(at);
    return {
      live: { pid, uid, image },
      row: {
        agent_id: agent.id,
        org_id: spec.orgId,
        event_id: randomUUID(),
        class_uid: 1007,
        activity_id: 1,
        process_pid: pid,
        process_uid: uid,
        process_name: name ?? basename(image),
        process_created_time: time,
        process_parent_pid: parentPid,
        image_file_name: image,
        time,
      } as Row,
    };
  };

  /** A network logon (type 3) of `agent` from `source` at `at`: a success, or a wrong password. */
  const logonRow = (
    agent: Agent,
    at: number,
    source: string,
    userName: string,
    userUid: string,
    failed: boolean,
  ): Row => ({
    agent_id: agent.id,
    org_id: spec.orgId,
    event_id: randomUUID(),
    class_uid: 3002,
    activity_id: 1,
    process_pid: 0,
    process_uid: "",
    process_name: "",
    src_ip: source,
    user_uid: userUid,
    user_name: userName,
    user_domain: "SIZING",
    logon_type_id: 3,
    status_id: failed ? 2 : 1,
    status_code: failed ? "0xc000006d" : "",
    status_detail: failed ? "0xc000006a" : "",
    auth_protocol: "NTLM",
    auth_protocol_id: 1,
    time: chTime(at),
  });

  const counts = {
    launch: 0,
    terminate: 0,
    network: 0,
    logon: 0,
    firing: 0,
    canary: 0,
    burst: 0,
    sweep: 0,
  };
  let firingSeq = 0;

  /** One agent's batch: its events over the BATCH_MS before `at`. */
  function batch(agent: Agent, at: number): Row[] {
    const rows: Row[] = [];
    const when = () => at - Math.floor(rand() * BATCH_MS);
    const r = spec.rates;
    for (let i = poisson(rand, r.launch * (BATCH_MS / 1000)); i > 0; i--) {
      const t = when();
      if (rand() < spec.f) {
        // A firing: an Office parent and its script-host child, the child's process name its
        // own, so that its dedup_key is new (services/ingest/src/detect/alerts.ts). The pair
        // takes two of the batch's Launches, so the Launch rate stays r's and f is the
        // fraction of Launch rows that fire.
        i -= 1;
        const parent = launch(agent, t - 200, WINWORD, parentOf(agent));
        firingSeq += 1;
        const child = launch(agent, t, POWERSHELL, parent.live.pid, `fire-${firingSeq}.exe`);
        rows.push(parent.row, child.row);
        agent.live.push(parent.live, child.live);
        counts.firing += 1;
        counts.launch += 2;
      } else {
        const image = IMAGES[Math.floor(rand() * IMAGES.length)] ?? IMAGES[0] ?? "";
        const l = launch(agent, t, image, parentOf(agent));
        rows.push(l.row);
        agent.live.push(l.live);
        counts.launch += 1;
      }
    }
    for (let i = poisson(rand, r.terminate * (BATCH_MS / 1000)); i > 0; i--) {
      const t = when();
      const ended = agent.live.length > 0 ? agent.live.shift() : undefined;
      const pid = ended?.pid ?? pidOf();
      const image = ended?.image ?? IMAGES[0] ?? "";
      rows.push({
        agent_id: agent.id,
        org_id: spec.orgId,
        event_id: randomUUID(),
        class_uid: 1007,
        activity_id: 2,
        process_pid: pid,
        process_uid: ended?.uid ?? `${pid}-${t}`,
        process_name: basename(image),
        process_exit_code: 0,
        process_parent_pid: null,
        image_file_name: image,
        time: chTime(t),
      });
      counts.terminate += 1;
    }
    for (let i = poisson(rand, r.network * (BATCH_MS / 1000)); i > 0; i--) {
      const image = IMAGES[8] ?? "";
      // A share of the connections reach a private address on SMB: N6's ends (SPEC-034), at a
      // rate no pid sweeps at.
      const toPrivate = rand() < (spec.privateShare ?? 0);
      rows.push({
        agent_id: agent.id,
        org_id: spec.orgId,
        event_id: randomUUID(),
        class_uid: 4001,
        activity_id: 1,
        process_pid: agent.parents[agent.parents.length - 1] ?? 4,
        process_uid: "",
        process_name: basename(image),
        image_file_name: image,
        src_ip: "10.0.0.10",
        src_port: 49152 + Math.floor(rand() * 16_000),
        dst_ip: toPrivate
          ? `10.1.${Math.floor(rand() * 250)}.${1 + Math.floor(rand() * 250)}`
          : `203.0.113.${1 + Math.floor(rand() * 250)}`,
        dst_port: toPrivate ? 445 : 443,
        net_protocol: "tcp",
        net_direction: "outbound",
        time: chTime(when()),
      });
      counts.network += 1;
    }
    for (let i = poisson(rand, r.logon * (BATCH_MS / 1000)); i > 0; i--) {
      if (spec.networkLogons === true) {
        // A network logon from the endpoint's own private address, a share of them a wrong
        // password: ends of L1, L2 and L3 (SPEC-034) in every batch, at rates none fires at.
        const [userName, userUid] =
          LOGON_ACCOUNTS[Math.floor(rand() * LOGON_ACCOUNTS.length)] ?? LOGON_ACCOUNTS[0];
        const failed = rand() < WRONG_PASSWORD_SHARE;
        rows.push(logonRow(agent, when(), agent.logonSource, userName, userUid, failed));
      } else {
        rows.push({
          agent_id: agent.id,
          org_id: spec.orgId,
          event_id: randomUUID(),
          class_uid: 3002,
          activity_id: 1,
          process_pid: 0,
          process_uid: "",
          process_name: "",
          user_uid: "S-1-5-18",
          user_name: "SYSTEM",
          user_domain: "NT AUTHORITY",
          logon_type_id: 5,
          status_id: 1,
          auth_protocol: "Negotiate",
          time: chTime(when()),
        });
      }
      counts.logon += 1;
    }
    // A long-lived process stays live: the table keeps the last 64 per agent.
    if (agent.live.length > 64) agent.live.splice(0, agent.live.length - 64);
    return rows;
  }

  function heartbeat(agent: Agent, at: number): Row {
    agent.sequence += 1;
    return {
      agent_id: agent.id,
      sequence_number: agent.sequence,
      inner_sent_at: chTime(at).slice(0, 23),
      outer_sent_at: chTime(at).slice(0, 23),
      status: "online",
      uptime_seconds: Math.floor((at - start) / 1000) + 3600,
      nonce: randomUUID(),
    };
  }

  // The inserts, their latencies and their failures, per report interval.
  let inFlight = 0;
  let inserts = 0;
  let failures = 0;
  let delayedPosts = 0;
  let rowsInserted = 0;
  const latencies: number[] = [];
  const errors: Record<string, number> = {};
  const pending = new Set<Promise<void>>();

  function insert(table: "cges_events" | "heartbeats", values: Row[]): void {
    if (values.length === 0) return;
    inFlight += 1;
    const t0 = performance.now();
    const p = ch
      .insert({ table, values, format: "JSONEachRow" })
      .then(
        () => {
          inserts += 1;
          if (table === "cges_events") rowsInserted += values.length;
          latencies.push(performance.now() - t0);
        },
        (e: unknown) => {
          failures += 1;
          const m = String(e instanceof Error ? e.message : e).slice(0, 160);
          errors[m] = (errors[m] ?? 0) + 1;
        },
      )
      .finally(() => {
        inFlight -= 1;
        pending.delete(p);
      });
    pending.add(p);
  }

  let nextCanaryAt = start + spec.canaryEveryMs;
  let canarySeq = 0;
  const correlationEveryMs = spec.correlationCanaryEveryMs ?? 0;
  let nextCorrelationAt = start + correlationEveryMs;
  let correlationSeq = 0;
  let nextReportAt = start + REPORT_MS;
  const secondRows: Row[] = [];
  const secondBeats: Row[] = [];
  let nextSecondAt = start + 1000;

  while (Date.now() < end) {
    const now = Date.now();
    for (const agent of agents) {
      if (agent.nextPostAt > now) continue;
      if (spec.insert === "post" && inFlight >= MAX_IN_FLIGHT - 1) {
        delayedPosts += 1;
        break;
      }
      const rows = batch(agent, now);
      // An agent with nothing to send POSTs at its heartbeat interval alone.
      const due = rows.length > 0 || now - agent.lastPostAt >= HEARTBEAT_MS;
      agent.nextPostAt += BATCH_MS;
      if (agent.nextPostAt <= now) agent.nextPostAt = now + BATCH_MS;
      if (!due) continue;
      agent.lastPostAt = now;
      if (spec.insert === "post") {
        insert("heartbeats", [heartbeat(agent, now)]);
        insert("cges_events", rows);
      } else {
        secondBeats.push(heartbeat(agent, now));
        secondRows.push(...rows);
      }
    }

    if (spec.canaryEveryMs > 0 && now >= nextCanaryAt) {
      // The canary: an Office parent and its PowerShell child, in a POST of its own, from the
      // next agent in turn, so that its dedup_key and its incident are its own.
      const agent = agents[canarySeq % agents.length];
      if (agent !== undefined) {
        canarySeq += 1;
        const parent = launch(agent, now - 1200, WINWORD, parentOf(agent));
        const child = launch(agent, now - 1000, POWERSHELL, parent.live.pid);
        insert("cges_events", [parent.row, child.row]);
        counts.canary += 1;
        emit("canary", {
          kind: "process",
          seq: canarySeq,
          agentId: agent.id,
          eventId: child.row.event_id,
          sentAtMs: now,
          offsetMs: now - start,
        });
      }
      nextCanaryAt += spec.canaryEveryMs;
    }

    if (correlationEveryMs > 0 && now >= nextCorrelationAt) {
      // SPEC-034 corr_ac_012's canaries, each in a POST of its own from the next agent in turn,
      // so that each alert's key (agent, rule, 5-minute bucket) is its own: an L1 burst, ten
      // wrong passwords from one public address over 27 s; and an N6 sweep, one pid to 25
      // private addresses over 24 s. Each fires at its newest event alone, the canary's.
      correlationSeq += 1;
      const burstAgent = agents[(2 * correlationSeq) % agents.length];
      const sweepAgent = agents[(2 * correlationSeq + 1) % agents.length];
      if (burstAgent !== undefined) {
        const source = `198.51.100.${1 + (correlationSeq % 250)}`;
        const burst = Array.from({ length: 10 }, (_, i) =>
          logonRow(
            burstAgent,
            now - 30_000 + 3000 * i,
            source,
            "alice",
            LOGON_ACCOUNTS[1][1],
            true,
          ),
        );
        insert("cges_events", burst);
        counts.burst += 1;
        emit("canary", {
          kind: "burst",
          seq: correlationSeq,
          agentId: burstAgent.id,
          eventId: burst[9]?.event_id,
          sentAtMs: now,
          offsetMs: now - start,
        });
      }
      if (sweepAgent !== undefined) {
        const pid = pidOf();
        const subnet = correlationSeq % 250;
        const sweep: Row[] = Array.from({ length: 25 }, (_, i) => ({
          agent_id: sweepAgent.id,
          org_id: spec.orgId,
          event_id: randomUUID(),
          class_uid: 4001,
          activity_id: 1,
          process_pid: pid,
          process_uid: "",
          process_name: "",
          image_file_name: "",
          src_ip: "10.0.0.10",
          src_port: 49152 + i,
          dst_ip: `10.3.${subnet}.${1 + i}`,
          dst_port: 445,
          net_protocol: "tcp",
          net_direction: "outbound",
          time: chTime(now - 25_000 + 1000 * i),
        }));
        insert("cges_events", sweep);
        counts.sweep += 1;
        emit("canary", {
          kind: "sweep",
          seq: correlationSeq,
          agentId: sweepAgent.id,
          eventId: sweep[24]?.event_id,
          sentAtMs: now,
          offsetMs: now - start,
        });
      }
      nextCorrelationAt += correlationEveryMs;
    }

    if (spec.insert === "second" && now >= nextSecondAt) {
      insert("heartbeats", secondBeats.splice(0));
      insert("cges_events", secondRows.splice(0));
      nextSecondAt += 1000;
    }

    if (now >= nextReportAt) {
      emit("progress", {
        offsetMs: now - start,
        rowsInserted,
        inserts,
        failures,
        inFlight,
        delayedPosts,
        insertMs: quantiles(latencies.splice(0)),
        errors,
        counts,
      });
      nextReportAt += REPORT_MS;
    }
    await new Promise((resolve) => setTimeout(resolve, TICK_MS));
  }

  if (spec.insert === "second") {
    insert("heartbeats", secondBeats.splice(0));
    insert("cges_events", secondRows.splice(0));
  }
  await Promise.allSettled([...pending]);
  await ch.close();
  emit("done", {
    elapsedMs: Date.now() - start,
    rowsInserted,
    inserts,
    failures,
    delayedPosts,
    errors,
    counts,
  });
}

main().catch((e: unknown) => {
  emit("error", { error: String(e instanceof Error ? e.stack : e) });
  process.exitCode = 1;
});
