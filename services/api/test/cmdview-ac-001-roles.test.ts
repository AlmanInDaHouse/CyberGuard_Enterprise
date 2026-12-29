import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import {
  type CommandLine,
  alertCiting,
  alertLines,
  eventLine,
  incidentLines,
  incidentOf,
  insertLines,
  read,
} from "./helpers/command-lines.js";
import {
  type ExplorerApp,
  HOUR,
  MINUTE,
  type Role,
  auditRowsOf,
  chTime,
  counted,
  explorerApp,
  isoAt,
  queryString,
  session,
} from "./helpers/explorer.js";
import { pdfText, stripWs } from "./helpers/pdf.js";

// cmdview_ac_001 — SPEC-041 §Operational §1 and §2, §Data contracts §3: each route answers an
// analyst and an admin with 200, a request with no session with 401 and a viewer with 403, its
// `access.denied` row and no query to ClickHouse. No answer of another route holds a line, for any
// role.

const ORG = `cmdview-001-${globalThis.crypto.randomUUID().slice(0, 8)}`;
const AT = "2026-12-20T10:00:00.000Z";
const TIME = chTime(AT, "123456");
const AGENT = globalThis.crypto.randomUUID();
const EVENT = globalThis.crypto.randomUUID();
const WORD = `zqxline${globalThis.crypto.randomUUID().slice(0, 8)}`;
const LINE = `probe.exe --note ${WORD}`;
const ROLES: Role[] = ["admin", "analyst", "viewer"];

let config: Config;
let h: ExplorerApp;
let queries: () => number;
let alertId: string;
let incidentId: string;
let routes: [pattern: string, url: string][];

beforeAll(async () => {
  config = inject("apiConfig");
  await insertLines(config, [
    { eventId: EVENT, agentId: AGENT, orgId: ORG, time: TIME, line: LINE },
  ]);
  const cited = { orgId: ORG, agentId: AGENT };
  alertId = await alertCiting(config, { ...cited, sourceEvents: [EVENT], time: TIME });
  incidentId = await incidentOf(config, { ...cited, alertIds: [alertId] });
  routes = [
    ["/v1/alerts/:id/command-lines", alertLines(alertId)],
    ["/v1/incidents/:id/command-lines", incidentLines(incidentId)],
    ["/v1/events/:id/command-line", eventLine(EVENT, { agent_id: AGENT, event_time: TIME })],
  ];
  h = await explorerApp(config, {
    over: (s) => {
      const c = counted(s.ch);
      queries = c.count;
      return { ch: c.ch };
    },
  });
});

afterAll(async () => {
  await h?.close();
});

test("cmdview_ac_001: each route answers an analyst and an admin with the line", async () => {
  for (const role of ["analyst", "admin"] as Role[]) {
    const { token } = await session(config, role, ORG);
    for (const [pattern, url] of routes) {
      const res = await read(h.app, token, url);
      expect(res.statusCode, `${role} ${pattern}`).toBe(200);
      const body = res.json() as CommandLine & { items?: CommandLine[] };
      const [line] = body.items ?? [body];
      expect(line, `${role} ${pattern}`).toMatchObject({ event_id: EVENT, command_line: LINE });
    }
  }
});

test("cmdview_ac_001: without a session each route answers 401", async () => {
  for (const [pattern, url] of routes) {
    const res = await read(h.app, null, url);
    expect(res.statusCode, pattern).toBe(401);
    expect(res.json(), pattern).toEqual({ error: "unauthorized" });
  }
});

test("cmdview_ac_001: a viewer's request answers 403 with one access.denied row and no query, whatever its parameters", async () => {
  for (const [pattern, url] of routes) {
    for (const asked of [url, `${url.split("?")[0]}?other=1`]) {
      const { token, userId } = await session(config, "viewer", ORG);
      const before = queries();
      const res = await read(h.app, token, asked);
      expect(res.statusCode, pattern).toBe(403);
      expect(res.json(), pattern).toEqual({ error: "forbidden" });
      const rows = await auditRowsOf(config, userId);
      expect(rows, pattern).toHaveLength(1);
      expect(rows[0], pattern).toMatchObject({
        action: "access.denied",
        outcome: "denied",
        detail: { reason: "role", route: `GET ${pattern}` },
      });
      expect(queries(), pattern).toBe(before);
    }
  }
});

test("cmdview_ac_001: no answer of the alert, the incident, the drill, the search, the timeline, the export or the report holds a line, for any role", async () => {
  const range = { from: isoAt(AT, -MINUTE), to: isoAt(AT, HOUR) };
  const others: [url: string, roles: Role[]][] = [
    [`/v1/alerts?agent_id=${AGENT}`, ROLES],
    [`/v1/alerts/${alertId}`, ROLES],
    ["/v1/incidents", ROLES],
    [`/v1/incidents/${incidentId}`, ROLES],
    [`/v1/incidents/${incidentId}/events`, ROLES],
    [`/v1/events?${queryString({ ...range, agent_id: AGENT })}`, ROLES],
    [`/v1/events/timeline?${queryString({ ...range, agent_id: AGENT })}`, ROLES],
    [`/v1/incidents/${incidentId}/forensic-export`, ["admin", "analyst"]],
    [`/v1/incidents/${incidentId}/report`, ["admin", "analyst"]],
  ];
  for (const [url, roles] of others) {
    for (const role of roles) {
      const { token } = await session(config, role, ORG);
      const res = await read(h.app, token, url);
      const what = `${role} ${url.split("?")[0]}`;
      expect(res.statusCode, what).toBe(200);
      const pdf = String(res.headers["content-type"]).startsWith("application/pdf");
      const text = pdf ? stripWs(await pdfText(res.rawPayload)) : res.body;
      // The answer is about the event whose line it leaves out; the report names its incident.
      const about = url.endsWith("/report")
        ? incidentId
        : /\/events|export/.test(url)
          ? EVENT
          : AGENT;
      expect(text, what).toContain(about);
      expect(text.includes(WORD), what).toBe(false);
      if (!pdf) expect(res.body, what).not.toContain("command_line");
    }
  }
});
