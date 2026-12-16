import { type ChildProcess, spawn } from "node:child_process";
import { type Server, createServer, request } from "node:http";
import type { AddressInfo } from "node:net";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import {
  HOUR,
  MINUTE,
  chException,
  chTime,
  closedPort,
  eventRowsOf,
  insertEvents,
  isoAt,
  queryString,
  session,
} from "./helpers/explorer.js";

// explore_ac_011 — SPEC-032 §Operational §5: with API_LOG_LEVEL at `trace`, the api, run as a
// program, answers a search and a timeline whose parameters carry marker values with 200, then a
// 422 and a 503 from a ClickHouse stand-in whose errors' messages quote the markers, then a 500
// from a stand-in answer it cannot read that holds them. No line the process writes, on its
// standard output or its standard error (its loggers, the stores' clients' and the console's),
// holds a marker; the lines of the 422, the 503 and the 500 carry the error's code and the
// request's id. The stand-in passes the 200s' queries through to the suite's ClickHouse. The
// numeric filters (`port`, `logon_type_id`) are sent too, but not looked for: a number can
// appear in a line for another reason.

const PACKAGE_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const ORG = `explore-011-${globalThis.crypto.randomUUID().slice(0, 8)}`;
const FROM = "2026-11-03T10:00:00.000Z";
const TO = isoAt(FROM, HOUR);
const AGENT = "7e57a9e0-5eed-4ab1-9c0d-0dd1ce7e5711";

const MARKERS = {
  image: "zqxImageMarker",
  parent_image: "zqxParentMarker",
  ip: "198.51.100.177",
  process_uid: "zqx-process-uid-marker",
  user_uid: "S-1-5-21-424242-777-zqx",
  user_name: "ZqxUserNameMarker",
  user_domain: "ZqxDomainMarker",
};
const SEARCH = {
  from: FROM,
  to: TO,
  ...MARKERS,
  port: "47613",
  logon_type_id: "11",
};
const TIMELINE = { from: FROM, to: TO, agent_id: AGENT };
const QUOTED = Object.values(MARKERS).concat(AGENT).join("', '");

type Mode = "pass" | "limit" | "error" | "unreadable";

let config: Config;
let mode: Mode = "pass";
let standIn: Server;
let child: ChildProcess;
let url: string;
let output = "";

/** The stand-in: in `pass` mode a proxy to the suite's ClickHouse; otherwise ClickHouse's error,
 *  or an answer that is not JSONEachRow, each quoting the markers. */
function startStandIn(target: URL): Promise<Server> {
  const server = createServer((req, res) => {
    if (mode === "pass") {
      const up = request(
        {
          host: target.hostname,
          port: target.port,
          path: req.url,
          method: req.method,
          headers: req.headers,
        },
        (answer) => {
          res.writeHead(answer.statusCode ?? 502, answer.headers);
          answer.pipe(res);
        },
      );
      up.on("error", () => res.destroy());
      req.pipe(up);
      return;
    }
    req.resume();
    req.on("end", () => {
      if (mode === "unreadable") {
        res.writeHead(200, { "content-type": "text/plain" });
        res.end(`{"event_id": ['${QUOTED}'] not json\n`);
        return;
      }
      const [code, name, text] =
        mode === "limit"
          ? [159, "TIMEOUT_EXCEEDED", `Timeout exceeded while reading '${QUOTED}'`]
          : [27, "CANNOT_PARSE_INPUT_ASSERTION_FAILED", `Cannot parse input: '${QUOTED}'`];
      res.writeHead(500, {
        "content-type": "text/plain",
        "x-clickhouse-exception-code": String(code),
      });
      res.end(`${chException(code, name, text)}\n`);
    });
  });
  return new Promise((resolve) =>
    server.listen({ host: "127.0.0.1", port: 0 }, () => resolve(server)),
  );
}

beforeAll(async () => {
  config = inject("apiConfig");
  await insertEvents(config, [
    {
      eventId: globalThis.crypto.randomUUID(),
      agentId: AGENT,
      orgId: ORG,
      time: chTime(isoAt(FROM, MINUTE)),
      classUid: 1007,
      imageFileName: "C:\\Windows\\System32\\cmd.exe",
    },
  ]);
  standIn = await startStandIn(new URL(config.API_CH_URL));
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
  child.stdout?.setEncoding("utf8").on("data", (d: string) => {
    output += d;
  });
  child.stderr?.setEncoding("utf8").on("data", (d: string) => {
    output += d;
  });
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

async function send(token: string, route: string, params: Record<string, string>) {
  const res = await fetch(`${url}${route}?${queryString(params)}`, {
    headers: { cookie: `cgsess=${token}` },
  });
  return { status: res.status, body: (await res.json()) as unknown };
}

/** The process's lines of the request whose audit row is `userId`'s last. */
async function linesOf(userId: string): Promise<Record<string, unknown>[]> {
  const rows = await eventRowsOf(config, userId);
  const id = rows.at(-1)?.correlation_id;
  expect(id).toBeTruthy();
  // The process writes its lines as the request ends: give the pipe a moment.
  await new Promise((r) => setTimeout(r, 300));
  return output
    .split("\n")
    .filter((l) => l.startsWith("{"))
    .map((l) => JSON.parse(l) as Record<string, unknown>)
    .filter((l) => l.reqId === id);
}

test("no line the api's process writes holds a marker, and the 422, 503 and 500 lines carry the error's code and the request's id", async () => {
  const { token, userId } = await session(config, "admin", ORG);

  mode = "pass";
  expect((await send(token, "/v1/events", SEARCH)).status).toBe(200);
  expect((await send(token, "/v1/events/timeline", TIMELINE)).status).toBe(200);
  const passed = await linesOf(userId);
  expect(passed.some((l) => l.msg === "incoming request")).toBe(true);

  // Each answer, the code of the error its line carries: ClickHouse's for the 422 and the 503.
  const expected: [Mode, number, string, string | null][] = [
    ["limit", 422, "timeout", "159"],
    ["error", 503, "unavailable", "27"],
    ["unreadable", 500, "internal", null],
  ];
  for (const [m, status, error, chCode] of expected) {
    mode = m;
    for (const [route, params] of [
      ["/v1/events", SEARCH],
      ["/v1/events/timeline", TIMELINE],
    ] as const) {
      const res = await send(token, route, params);
      expect(res.status, `${m} ${route}`).toBe(status);
      expect(res.body).toEqual({ error });
      const lines = await linesOf(userId);
      const errorLines = lines.filter(
        (l) => typeof l.error === "object" && l.error !== null && "code" in l.error,
      );
      expect(errorLines.length, `${m} ${route}`).toBeGreaterThan(0);
      for (const l of errorLines) {
        const e = l.error as { code?: unknown; cause?: { code?: unknown } };
        expect(e.code ?? e.cause?.code, `${m} ${route}`).toBeDefined();
        if (chCode !== null) expect([e.code, e.cause?.code]).toContain(chCode);
      }
    }
  }
  mode = "pass";

  // A HEAD, which the routes do not take, and a path no route takes: neither line holds a value.
  const head = await fetch(`${url}/v1/events?${queryString(SEARCH)}`, {
    method: "HEAD",
    headers: { cookie: `cgsess=${token}` },
  });
  expect(head.status).toBe(404);
  const stray = await fetch(`${url}/v1/event?${queryString(SEARCH)}`, {
    headers: { cookie: `cgsess=${token}` },
  });
  expect(stray.status).toBe(404);
  expect(await stray.text()).not.toContain(MARKERS.image);

  await new Promise((r) => setTimeout(r, 500));
  const text = output.toLowerCase();
  for (const marker of [...Object.values(MARKERS), AGENT]) {
    expect(text.includes(marker.toLowerCase()), marker).toBe(false);
  }
  // The request lines name the routes' paths.
  expect(output).toContain('"url":"/v1/events"');
  expect(output).toContain('"url":"/v1/events/timeline"');
});
