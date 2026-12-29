import { type ChildProcess, spawn } from "node:child_process";
import { type Server, createServer, request } from "node:http";
import type { AddressInfo } from "node:net";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import {
  alertCiting,
  alertLines,
  eventLine,
  incidentLines,
  incidentOf,
  insertLines,
  readingsOf,
} from "./helpers/command-lines.js";
import { chException, chTime, closedPort, session } from "./helpers/explorer.js";

// cmdview_ac_007 — SPEC-041 §Data contracts §3 and §Operational §5: every answer of the three routes
// is `no-store` and none has a HEAD form. With API_LOG_LEVEL at `trace`, the api, run as a program,
// answers a line, and then 503 to a ClickHouse whose error quotes one, in its response's error,
// after its first rows, or in an answer that cannot be read; no line the process writes, on its
// standard output or its standard error, holds a word of it, and the lines of the 503 carry the
// error's type and code.

const PACKAGE_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const ORG = `cmdview-007-${globalThis.crypto.randomUUID().slice(0, 8)}`;
const TIME = chTime("2026-12-20T10:00:00.000Z", "123456");
const AGENT = globalThis.crypto.randomUUID();
const EVENT = globalThis.crypto.randomUUID();
const WORD = `zqxlog${globalThis.crypto.randomUUID().slice(0, 8)}`;
const LINE = `probe.exe --note ${WORD}`;

type Mode = "pass" | "error" | "late" | "unreadable";

let config: Config;
let mode: Mode = "pass";
let standIn: Server;
let child: ChildProcess;
let url: string;
let output = "";
let routes: string[];

/** In `pass` mode a proxy to the suite's ClickHouse; otherwise a failure whose text quotes a line. */
function startClickHouse(target: URL): Promise<Server> {
  const quoting = chException(27, "CANNOT_PARSE_INPUT_ASSERTION_FAILED", `Cannot parse '${LINE}'`);
  const server = createServer((req, res) => {
    if (mode === "pass") {
      const { hostname: host, port } = target;
      const { url: to, method, headers } = req;
      const up = request({ host, port, path: to, method, headers }, (answer) => {
        res.writeHead(answer.statusCode ?? 502, answer.headers);
        answer.pipe(res);
      });
      up.on("error", () => res.destroy());
      req.pipe(up);
      return;
    }
    req.resume();
    req.on("end", () => {
      const failed = mode === "error";
      res.writeHead(failed ? 500 : 200, {
        "content-type": "text/plain",
        ...(failed ? { "x-clickhouse-exception-code": "27" } : {}),
      });
      if (failed) res.end(`${quoting}\n`);
      else if (mode === "late") {
        res.end(`${JSON.stringify({ l_text: LINE })}\n${JSON.stringify({ exception: quoting })}\n`);
      } else res.end(`{"l_text": '${LINE}' not json\n`);
    });
  });
  return new Promise((resolve) =>
    server.listen({ host: "127.0.0.1", port: 0 }, () => resolve(server)),
  );
}

beforeAll(async () => {
  config = inject("apiConfig");
  await insertLines(config, [
    { eventId: EVENT, agentId: AGENT, orgId: ORG, time: TIME, line: LINE },
  ]);
  const cited = { orgId: ORG, agentId: AGENT };
  const alertId = await alertCiting(config, { ...cited, sourceEvents: [EVENT], time: TIME });
  const incidentId = await incidentOf(config, { ...cited, alertIds: [alertId] });
  routes = [
    alertLines(alertId),
    incidentLines(incidentId),
    eventLine(EVENT, { agent_id: AGENT, event_time: TIME }),
  ];

  standIn = await startClickHouse(new URL(config.API_CH_URL));
  const port = await closedPort();
  const env = Object.fromEntries(
    Object.entries(process.env).filter(([k]) => !k.startsWith("API_")),
  );
  child = spawn(process.execPath, ["--import", "tsx", "src/index.ts"], {
    cwd: PACKAGE_DIR,
    env: {
      ...env,
      API_PG_URL: config.API_PG_URL,
      API_REDIS_URL: config.API_REDIS_URL,
      API_CH_URL: `http://127.0.0.1:${(standIn.address() as AddressInfo).port}`,
      API_CH_USER: config.API_CH_USER,
      API_CH_PASSWORD: config.API_CH_PASSWORD,
      API_CH_DB: config.API_CH_DB,
      API_DB_ENC_PASSPHRASE: config.API_DB_ENC_PASSPHRASE,
      API_FORENSIC_PASSPHRASE: config.API_FORENSIC_PASSPHRASE,
      API_PORT: String(port),
      API_LOG_LEVEL: "trace",
    },
  });
  for (const stream of [child.stdout, child.stderr]) {
    stream?.setEncoding("utf8").on("data", (d: string) => {
      output += d;
    });
  }
  url = `http://127.0.0.1:${port}`;
  const begun = Date.now();
  for (;;) {
    const up = await fetch(`${url}/health`).then(
      (r) => r.status === 200,
      () => false,
    );
    if (up) break;
    if (child.exitCode !== null || Date.now() - begun > 60_000) {
      throw new Error(`the api did not start: ${output}`);
    }
    await new Promise((r) => setTimeout(r, 200));
  }
});

afterAll(async () => {
  child?.kill();
  await new Promise<void>((resolve) => (standIn ? standIn.close(() => resolve()) : resolve()));
});

async function send(token: string | null, route: string, method = "GET") {
  const res = await fetch(`${url}${route}`, {
    method,
    headers: token === null ? {} : { cookie: `cgsess=${token}` },
  });
  return { status: res.status, cache: res.headers.get("cache-control"), body: await res.text() };
}

test("cmdview_ac_007: every answer is no-store, and no route has a HEAD form", async () => {
  mode = "pass";
  const viewer = await session(config, "viewer", ORG);
  const { token, userId } = await session(config, "analyst", ORG);
  const absent = globalThis.crypto.randomUUID();
  const answers: [as: string | null, route: string, status: number][] = routes.flatMap((route) => [
    [token, route, 200],
    [null, route, 401],
    [viewer.token, route, 403],
    [token, `${route}${route.includes("?") ? "&" : "?"}other=1`, 400],
    [token, route.replace(/[0-9a-f-]{36}/, absent), 404],
    [token, route.replace(/[0-9a-f-]{36}/, "none"), 404],
  ]);
  for (const [as, route, status] of answers) {
    const res = await send(as, route);
    expect(res.status, route).toBe(status);
    expect(res.cache, `${status} ${route}`).toBe("no-store");
    expect(res.body.includes(WORD), `${status} ${route}`).toBe(status === 200);
  }
  for (const route of routes) expect((await send(token, route, "HEAD")).status, route).toBe(404);
  expect(await readingsOf(config, userId)).toHaveLength(3);
  // The 61st of a user's minute: the reads and the absent ids of above count.
  let last = await send(token, String(routes[0]));
  for (let i = 0; i < 60 && last.status === 200; i++) last = await send(token, String(routes[0]));
  expect(last.status).toBe(429);
  expect(last.cache).toBe("no-store");
});

test("cmdview_ac_007: with ClickHouse failing with a text that quotes a line, 503, and no line of the log holds a word of it", async () => {
  const { token, userId } = await session(config, "admin", ORG);
  for (const m of ["error", "late", "unreadable"] as Mode[]) {
    mode = m;
    for (const route of routes) {
      const before = output.length;
      const res = await send(token, route);
      expect(res.status, `${m} ${route}`).toBe(503);
      expect(res.cache, `${m} ${route}`).toBe("no-store");
      expect(res.body, `${m} ${route}`).toBe('{"error":"unavailable"}');
      // The process writes its lines as the request ends: give the pipe a moment.
      await new Promise((r) => setTimeout(r, 300));
      const lines = output
        .slice(before)
        .split("\n")
        .filter((l) => l.startsWith("{"))
        .map((l) => JSON.parse(l) as { msg?: string; error?: { type?: string; code?: string } });
      const failure = lines.filter((l) => l.msg === "store unavailable");
      expect(failure, `${m} ${route}`).toHaveLength(1);
      expect(failure[0]?.error?.type, `${m} ${route}`).toBeTruthy();
      if (m !== "unreadable") expect(failure[0]?.error?.code, `${m} ${route}`).toBe("27");
    }
  }
  mode = "pass";
  expect(await readingsOf(config, userId)).toEqual([]);
  await new Promise((r) => setTimeout(r, 500));
  expect(output).toContain('/command-lines"');
  expect(output.toLowerCase().includes(WORD)).toBe(false);
});
