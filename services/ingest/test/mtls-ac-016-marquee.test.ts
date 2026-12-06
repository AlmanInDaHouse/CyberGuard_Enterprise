import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { createClient } from "@clickhouse/client";
import { expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { startIngest } from "../src/server.js";
import { issueToken } from "./helpers/db.js";
import { isElevatedWindows, prepareAgent } from "./helpers/marquee-agent.js";

// SPEC-003 Amendment 2026-12-06, AC-016 (marquee, elevated, Windows) — the real agent on its
// normal path against the real stack on its own host, at a 30 s interval for 240 s: the
// server accepts one TLS connection from the agent on the heartbeat listener, and
// cges_events holds at most one accept on that listener's port. Before the amendment each
// POST's connection was accepted, and the accept, captured, made the next POST (debt #42).
// The POSTs are counted and logged, not asserted: in this harness the server's own
// reconnections to its stores are captured too. Skipped where the agent cannot capture.

const WINDOW_MS = 240_000;
const INTERVAL_S = 30;
const NL = String.fromCharCode(10);

const config: Config = inject("ingestConfig");

async function chRows<T>(query: string, params: Record<string, unknown>): Promise<T[]> {
  const ch = createClient({
    url: config.INGEST_CH_URL,
    username: config.INGEST_CH_USER,
    password: config.INGEST_CH_PASSWORD,
    database: config.INGEST_CH_DB,
  });
  try {
    const rs = await ch.query({ query, query_params: params, format: "JSONEachRow" });
    return (await rs.json()) as T[];
  } finally {
    await ch.close();
  }
}

test.skipIf(process.platform !== "win32" || !isElevatedWindows())(
  "mtls_ac_016 marquee: the agent keeps one connection to a server on its own host",
  async () => {
    const server = await startIngest({ ...config, INGEST_ENROLL_TLS: true });
    try {
      const token = await issueToken(config);
      const agent = prepareAgent({
        enrollUrl: server.enrollUrl,
        heartbeatUrl: server.heartbeatUrl,
        caCertPem: server.caCertPem,
        token,
      });
      // The production interval (agent/cg-agent/src/config.rs) in place of the marquees' 1 s.
      const toml = readFileSync(agent.agentTomlPath, "utf8");
      const at = toml.indexOf("[enrollment]");
      const head = toml
        .slice(0, at)
        .replace(`interval_seconds = 1${NL}`, `interval_seconds = ${INTERVAL_S}${NL}`);
      expect(head).toContain(`interval_seconds = ${INTERVAL_S}${NL}`);
      writeFileSync(agent.agentTomlPath, head + toml.slice(at));

      const result = await agent.run(WINDOW_MS);
      expect(result.endedByHarness, "the agent runs the whole window").toBe(true);
      const agentId = (
        JSON.parse(readFileSync(join(agent.identityDir, "identity.json"), "utf-8")) as {
          agent_id: string;
        }
      ).agent_id;
      const listenerPort = Number(new URL(server.heartbeatUrl).port);

      // The server's accepts of connections to its heartbeat listener, as the agent captured
      // them: inbound 4001 rows whose local port is the listener's.
      const accepts = await chRows<{ src_port: number; time: string }>(
        "SELECT src_port, toString(time) AS time FROM cges_events FINAL WHERE agent_id = {id:String} AND class_uid = 4001 AND net_direction = 'inbound' AND dst_port = {port:UInt16} ORDER BY time",
        { id: agentId, port: listenerPort },
      );
      const posts = await chRows<{ n: string }>(
        "SELECT toString(count()) AS n FROM heartbeats WHERE agent_id = toUUID({id:String})",
        { id: agentId },
      );

      // The agent's own account of its connections: each POST it sent, and over which.
      const byConnection: Record<string, number> = {};
      for (const line of result.stdout.split(NL)) {
        let j: { fields?: Record<string, unknown> };
        try {
          j = JSON.parse(line);
        } catch {
          continue;
        }
        if (j.fields?.message !== "signed heartbeat sent") continue;
        const kind = String(j.fields.connection ?? "(none)");
        byConnection[kind] = (byConnection[kind] ?? 0) + 1;
      }
      console.info(
        JSON.stringify({
          event: "mtls_ac_016",
          window_ms: WINDOW_MS,
          interval_seconds: INTERVAL_S,
          posts_stored: Number(posts[0]?.n ?? 0),
          posts_by_connection: byConnection,
          listener_accepts: accepts,
        }),
      );

      expect(byConnection.new, "the agent opened one connection").toBe(1);
      expect(byConnection.kept ?? 0, "its other POSTs went over it").toBeGreaterThan(0);
      expect(
        accepts.length,
        "cges_events holds at most one accept on the listener's port",
      ).toBeLessThanOrEqual(1);
    } finally {
      await server.close();
    }
  },
  WINDOW_MS + 180_000,
);
