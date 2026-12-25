// @vitest-environment node
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, test, vi } from "vitest";
import { POST as isolate } from "../app/api/response/isolate/route";
import { POST as kill } from "../app/api/response/kill/route";
import { POST as release } from "../app/api/response/release/route";
import { getAgent } from "../src/lib/api/agents";
import type { ApiClient } from "../src/lib/api/client";
import { type HostItem, type OrderObject, getOrders } from "../src/lib/api/response";
import type { AuthApi } from "../src/lib/auth/api";
import { MUTATIONS, MUTATION_BODY_LIMIT, handleMutation } from "../src/lib/auth/mutations";

// responsedash_ac_004 (the handlers) — SPEC-037 §Operational §10, as dash_ac_009 asks: each of the
// three handlers refuses a cross-site request before it reads anything, forwards the CSRF cookie
// as `x-csrf-token` and `X-Forwarded-For`, and answers `no-store`. The hosts are a list of 1 to 100
// ids, each a UUID. The last block runs the handlers and the pages' reads against the real api
// in-process.

const ORIGIN = "https://soc.example";
const SAME_ORIGIN = { origin: ORIGIN, host: "soc.example", "sec-fetch-site": "same-origin" };
const COOKIES = "theme=dark; __Host-cgsess=tok-rd4; __Host-cgcsrf=csrf-rd4";
const id = (n: number) => `3f2b8c1e-5a4d-4e6f-9a7b-${String(n).padStart(12, "0")}`;
const ids = (n: number) => Array.from({ length: n }, (_v, i) => id(i));

type Handler = (req: Request) => Promise<Response>;

interface Case {
  name: string;
  handler: Handler;
  body: Record<string, unknown>;
  /** Bodies the handler refuses with 400 without calling the api. */
  refused: unknown[];
}

const said = { reason: "files encrypted, INC-4411", totp_code: "123456" };
/** What a list of hosts may not be. */
const badHosts: unknown[] = [
  { agent_ids: [], ...said },
  { agent_ids: ids(101), ...said },
  { agent_ids: id(1), ...said },
  { agent_ids: { 0: id(1) }, ...said },
  { agent_ids: null, ...said },
  { agent_ids: [id(1), 7], ...said },
  { agent_ids: [id(1), null], ...said },
  { agent_ids: [id(1), "not-a-uuid"], ...said },
  { agent_ids: [`${id(1)}/x`], ...said },
  { agent_ids: [[id(1)]], ...said },
  { ...said },
  { agent_ids: [id(1)], reason: "r" },
  { agent_ids: [id(1)], reason: 1, totp_code: "123456" },
  { agent_ids: [id(1)], reason: "r", totp_code: 123456 },
  { agent_ids: [id(1)], ...said, action: "kill" },
];

const CASES: Case[] = [
  {
    name: "response/isolate",
    handler: isolate,
    body: { agent_ids: ids(3), ...said },
    refused: badHosts,
  },
  {
    name: "response/release",
    handler: release,
    body: { agent_ids: ids(1), ...said },
    refused: badHosts,
  },
  {
    name: "response/kill",
    handler: kill,
    body: { event_id: id(7), ...said },
    refused: [
      { event_id: [id(7)], ...said },
      { event_id: 7, ...said },
      { ...said },
      // A process is named by its event, never by a pid or a path.
      { event_id: id(7), ...said, pid: 4312 },
      { event_id: id(7), ...said, image_path: "C:/x.exe" },
      { event_id: id(7), reason: "r" },
    ],
  },
];

const fetchMock = vi.fn(async (_url: URL | string, _init?: RequestInit) => new Response(null));

function answer(status: number, body?: unknown) {
  fetchMock.mockResolvedValue(
    new Response(body === undefined ? null : JSON.stringify(body), {
      status,
      headers: body === undefined ? {} : { "content-type": "application/json" },
    }),
  );
}

function call(c: Case, headers: Record<string, string> = {}, body?: string) {
  return c.handler(
    new Request(`${ORIGIN}/api/${c.name}`, {
      method: "POST",
      headers: { ...SAME_ORIGIN, "content-type": "application/json", cookie: COOKIES, ...headers },
      body: body ?? JSON.stringify(c.body),
    }),
  );
}

const sent = () => {
  const [url, init] = fetchMock.mock.calls[0] ?? [];
  return { url: String(url), init, headers: new Headers(init?.headers) };
};

describe("responsedash_ac_004", () => {
  beforeEach(() => {
    fetchMock.mockReset();
    vi.stubGlobal("fetch", fetchMock);
    vi.stubEnv("API_BASE_URL", "http://api.internal:8081");
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.unstubAllEnvs();
  });

  describe.each(CASES)("POST /api/$name", (c) => {
    test.each([
      ["an Origin of another host", { origin: "https://evil.example" }],
      ["no Origin", { origin: "" }],
      ["Sec-Fetch-Site cross-site", { "sec-fetch-site": "cross-site" }],
      ["Sec-Fetch-Site same-site", { "sec-fetch-site": "same-site" }],
    ])("%s answers 403 without calling the api", async (_n, headers) => {
      const res = await call(c, headers);
      expect(res.status).toBe(403);
      expect(await res.json()).toEqual({ error: "forbidden" });
      expect(res.headers.get("cache-control")).toBe("no-store");
      expect(res.headers.getSetCookie()).toEqual([]);
      expect(fetchMock).not.toHaveBeenCalled();
    });

    test("forwards the body, the session, the CSRF cookie as x-csrf-token and X-Forwarded-For", async () => {
      answer(200, { ok: true });
      const res = await call(c, { "x-forwarded-for": "203.0.113.7, 10.0.0.2" });
      expect(res.status).toBe(200);
      expect(res.headers.get("cache-control")).toBe("no-store");
      const { url, init, headers } = sent();
      expect(url).toBe(`http://api.internal:8081/v1/${c.name}`);
      expect(init?.method).toBe("POST");
      expect(headers.get("cookie")).toBe("cgsess=tok-rd4");
      expect(headers.get("x-csrf-token")).toBe("csrf-rd4");
      expect(headers.get("x-forwarded-for")).toBe("203.0.113.7, 10.0.0.2");
      expect(JSON.parse(String(init?.body))).toEqual(c.body);
    });

    test("without the session or the CSRF cookie, 401 without calling the api", async () => {
      for (const cookie of ["__Host-cgcsrf=csrf-rd4", "__Host-cgsess=tok-rd4"]) {
        const res = await call(c, { cookie });
        expect(res.status).toBe(401);
        expect(res.headers.get("cache-control")).toBe("no-store");
      }
      expect(fetchMock).not.toHaveBeenCalled();
    });

    test("a body of another shape, another media type or past 16 KiB is 400 without calling the api", async () => {
      for (const body of [...c.refused, [], null]) {
        const res = await call(c, {}, JSON.stringify(body));
        expect(res.status, JSON.stringify(body)).toBe(400);
        expect(await res.json()).toEqual({ error: "bad_request" });
        expect(res.headers.get("cache-control")).toBe("no-store");
      }
      expect((await call(c, { "content-type": "text/plain" })).status).toBe(400);
      const text = JSON.stringify(c.body);
      const past = text + " ".repeat(MUTATION_BODY_LIMIT + 1 - text.length);
      expect((await call(c, {}, past)).status).toBe(400);
      expect(fetchMock).not.toHaveBeenCalled();
    });

    test("passes the api's answer and its error codes through, the session standing", async () => {
      answer(201, { command_id: id(1) });
      let res = await call(c);
      expect(res.status).toBe(201);
      expect(await res.json()).toEqual({ command_id: id(1) });
      for (const [status, error] of [
        [400, "bad_request"],
        [401, "unauthorized"],
        [403, "forbidden"],
        [403, "totp_rejected"],
        [404, "not_found"],
        [409, "no_kernel_time"],
        [429, "rate_limited"],
        [503, "unavailable"],
      ] as const) {
        answer(status, { error, detail: "not passed on" });
        res = await call(c);
        expect(res.status).toBe(status);
        expect(await res.json()).toEqual({ error });
        expect(res.headers.get("cache-control")).toBe("no-store");
        expect(res.headers.getSetCookie()).toEqual([]);
      }
      answer(500, { error: "internal" });
      expect((await call(c)).status).toBe(502);
      fetchMock.mockRejectedValue(new TypeError("fetch failed"));
      expect((await call(c)).status).toBe(503);
    });
  });

  // The api's bound (SPEC-037 §Data contracts §7), whose ids fit in the 16 KiB a handler reads with
  // the longest reason.
  test("100 hosts with a reason of 500 characters are sent on", async () => {
    answer(200, { items: [] });
    const body = { agent_ids: ids(100), reason: "🔒".repeat(500), totp_code: "123456" };
    const res = await call(CASES[0] as Case, {}, JSON.stringify(body));
    expect(res.status).toBe(200);
    expect(JSON.parse(String(sent().init?.body))).toEqual(body);
  });
});

// Against the real api in-process: three hosts isolated by one submission, one of them without a
// key; a process ended from its start; then what the pages read of both.
describe("responsedash_ac_004 — against the api", () => {
  const ORG = "responsedash-004";
  const loadApi = (specifier: string) => import(specifier);
  let stop: (() => Promise<void>) | undefined;
  let close: (() => Promise<void>) | undefined;
  let api: AuthApi;
  let client: ApiClient;
  let config: unknown;
  const hosts = { ready: "", keyless: "", other: "" };
  let launch = "";
  const browser: Record<string, { userId: string; email: string; token: string }> = {};
  let freshCode: (config: unknown, userId: string) => Promise<string>;

  beforeAll(async () => {
    const { startBackends } = await loadApi("@cyberguard/api/test/helpers/backends.js");
    const { buildServices } = await loadApi("@cyberguard/api/src/services.js");
    const { buildApp } = await loadApi("@cyberguard/api/src/app.js");
    const db = await loadApi("@cyberguard/api/test/helpers/db.js");
    const response = await loadApi("@cyberguard/api/test/helpers/response.js");
    freshCode = db.freshCode;

    const backends = await startBackends();
    stop = backends.stop;
    config = backends.config;
    const services = await buildServices(backends.config);
    const app = buildApp(services);
    await app.ready();
    close = async () => {
      await app.close();
      await services.close();
    };

    const keyId = services.commandKey.id;
    const seed = (over: Record<string, unknown>) =>
      response.seedAgent(services.pg, { orgId: ORG, keyId, ...over });
    hosts.ready = await seed({ hostname: "WS-READY" });
    hosts.keyless = await seed({ hostname: "WS-KEYLESS", keyId: null });
    hosts.other = await seed({ hostname: "WS-OTHER", orgId: `${ORG}-other` });
    launch = await response.seedLaunch(backends.config, { orgId: ORG, agentId: hosts.ready });
    for (const role of ["admin", "analyst", "viewer"]) {
      browser[role] = await response.signedIn(backends.config, ORG, role);
    }

    api = {
      async post(path, headers, body) {
        const res = await app.inject({ method: "POST", url: path, headers, payload: body });
        return { status: res.statusCode, setCookie: [], body: res.body ? res.json() : undefined };
      },
    };
    client = {
      async get(path, cookieHeader) {
        const res = await app.inject({
          method: "GET",
          url: path,
          headers: cookieHeader ? { cookie: cookieHeader } : {},
        });
        return { status: res.statusCode, body: res.json() };
      },
    };
  });
  afterAll(async () => {
    await close?.();
    await stop?.();
  });

  const session = (role: string) => `cgsess=${browser[role]?.token}`;

  /** A handler's call as `role`'s browser makes it, with `code` or else one of theirs that no act
   *  used. */
  async function order(
    role: string,
    act: "isolate" | "release" | "kill",
    body: object,
    code?: string,
  ) {
    const who = browser[role] as { userId: string; token: string };
    const route = {
      isolate: MUTATIONS.responseIsolate,
      release: MUTATIONS.responseRelease,
      kill: MUTATIONS.responseKill,
    }[act];
    return handleMutation(
      new Request(`${ORIGIN}/api/response/${act}`, {
        method: "POST",
        headers: {
          ...SAME_ORIGIN,
          "content-type": "application/json",
          cookie: `__Host-cgsess=${who.token}; __Host-cgcsrf=csrf-${who.token}`,
        },
        body: JSON.stringify({
          reason: "a test's order",
          totp_code: code ?? (await freshCode(config, who.userId)),
          ...body,
        }),
      }),
      api,
      route,
    );
  }

  test("an analyst isolates several hosts; the answer and the lists hold the shapes the pages read", async () => {
    const res = await order("analyst", "isolate", {
      agent_ids: [hosts.ready, hosts.keyless, hosts.other],
    });
    expect(res.status).toBe(200);
    const { items } = (await res.json()) as { items: HostItem[] };
    expect(items.map((i) => [i.agent_id, i.refused])).toEqual([
      [hosts.ready, null],
      [hosts.keyless, "no_key"],
      [hosts.other, "unknown_agent"],
    ]);
    const placed = items[0]?.order as OrderObject;
    expect(placed).toMatchObject({
      agent_id: hosts.ready,
      hostname: "WS-READY",
      action: "isolate",
      target: null,
      reason: "a test's order",
      ordered_by_email: browser.analyst?.email,
      outcome: null,
      state: "pending",
    });

    const listed = await getOrders(client, session("admin"), {
      agent_id: hosts.ready,
      action: "isolate",
      state: "pending",
    });
    expect(listed.ok && listed.data.items).toEqual([placed]);
    const agent = await getAgent(client, session("analyst"), hosts.keyless);
    expect(agent.ok && agent.data.response).toEqual({
      status: "no_key",
      isolation: "none",
      isolation_since: null,
      state_changed_at: expect.any(String),
      signature_refused_at: null,
    });
    expect(await getAgent(client, session("analyst"), hosts.other)).toEqual({
      ok: false,
      reason: "not_found",
    });
  });

  test("an admin ends a process from its start's event, and releases the host", async () => {
    const res = await order("admin", "kill", { event_id: launch });
    expect(res.status).toBe(201);
    const killed = (await res.json()) as OrderObject;
    expect(killed).toMatchObject({
      action: "kill",
      agent_id: hosts.ready,
      target: { event_id: launch, pid: 4312, image_path: "C:\\Probe\\probe.exe" },
    });
    const gone = await order("admin", "kill", { event_id: hosts.ready });
    expect(gone.status).toBe(404);
    expect((await order("admin", "release", { agent_ids: [hosts.ready] })).status).toBe(200);
  });

  test("a used code is the api's 403, the session standing; a viewer's order and reads are refused", async () => {
    const who = browser.analyst as { userId: string; token: string };
    const code = await freshCode(config, who.userId);
    const twice = () => order("analyst", "release", { agent_ids: [hosts.ready] }, code);
    expect((await twice()).status).toBe(200);
    const again = await twice();
    expect(again.status).toBe(403);
    expect(await again.json()).toEqual({ error: "totp_rejected" });
    expect(again.headers.getSetCookie()).toEqual([]);

    const viewer = await order("viewer", "isolate", { agent_ids: [hosts.ready] });
    expect(viewer.status).toBe(403);
    expect(await viewer.json()).toEqual({ error: "forbidden" });
    for (const read of [
      await getOrders(client, session("viewer"), {}),
      await getAgent(client, session("viewer"), hosts.ready),
    ]) {
      expect(read).toEqual({ ok: false, reason: "forbidden" });
    }
  });
});
