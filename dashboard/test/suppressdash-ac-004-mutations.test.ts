// @vitest-environment node
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { POST as ruleState } from "../app/api/rules/[id]/state/route";
import { POST as suppressionExpiry } from "../app/api/suppressions/[id]/expiry/route";
import { POST as suppressionRevoke } from "../app/api/suppressions/[id]/revoke/route";
import { POST as suppressionCreate } from "../app/api/suppressions/route";
import { MUTATION_BODY_LIMIT } from "../src/lib/auth/mutations";

// suppressdash_ac_004 (SPEC-031 §Operational §7): each of the four handlers of the detection
// controls refuses a cross-site request, forwards the CSRF cookie as `x-csrf-token` and
// `X-Forwarded-For`, and answers `no-store`, as dash_ac_009 asks of SPEC-026's. A body is sent on
// with the route's fields alone, each of its type: a suppression's `conditions` an object of §2's
// keys, each a string; `days` an integer; `enabled` a boolean. A rule's `[id]` is a rule id, a
// suppression's a UUID.

const ORIGIN = "https://soc.example";
const SAME_ORIGIN = { origin: ORIGIN, host: "soc.example", "sec-fetch-site": "same-origin" };
const COOKIES = "theme=dark; __Host-cgsess=tok-sd004; __Host-cgcsrf=csrf-sd004";
const ID = "3f2b8c1e-5a4d-4e6f-9a7b-1c2d3e4f5a6b";
const RULE = "rule.office_spawns_script_host";

type Handler = (req: Request, ctx: { params: Promise<{ id: string }> }) => Promise<Response>;

interface Case {
  name: string;
  handler: Handler;
  id: string | undefined;
  api: string;
  body: Record<string, unknown>;
  /** Bodies the handler refuses with 400 without calling the api. */
  refused: unknown[];
  /** `[id]`s the handler answers 404 without calling the api. */
  badIds: string[];
}

const CASES: Case[] = [
  {
    name: "suppressions",
    handler: suppressionCreate as Handler,
    id: undefined,
    api: "/v1/suppressions",
    body: {
      rule_id: RULE,
      conditions: { agent_id: ID, image: "C:/Tools/a.exe" },
      days: 30,
      reason: "the inventory tool",
    },
    refused: [
      { rule_id: RULE, conditions: {}, days: "30", reason: "r" },
      { rule_id: RULE, conditions: {}, days: 1.5, reason: "r" },
      { rule_id: RULE, conditions: { image: 1 }, days: 30, reason: "r" },
      { rule_id: RULE, conditions: { host: "pc-1" }, days: 30, reason: "r" },
      { rule_id: RULE, conditions: "image", days: 30, reason: "r" },
      { rule_id: RULE, conditions: [], days: 30, reason: "r" },
      { rule_id: RULE, conditions: null, days: 30, reason: "r" },
      { rule_id: RULE, days: 30, reason: "r" },
      { rule_id: RULE, conditions: {}, days: 30, reason: "r", extra: "x" },
    ],
    badIds: [],
  },
  {
    name: "suppressions/[id]/expiry",
    handler: suppressionExpiry,
    id: ID,
    api: `/v1/suppressions/${ID}/expiry`,
    body: { days: 7 },
    refused: [{ days: "7" }, { days: 7, extra: 1 }, {}, { days: null }],
    badIds: ["not-a-uuid", `${ID}/x`, RULE],
  },
  {
    name: "suppressions/[id]/revoke",
    handler: suppressionRevoke,
    id: ID,
    api: `/v1/suppressions/${ID}/revoke`,
    body: {},
    refused: [{ reason: "x" }, [], null],
    badIds: ["not-a-uuid", "../../auth/logout"],
  },
  {
    name: "rules/[id]/state",
    handler: ruleState,
    id: RULE,
    api: `/v1/rules/${RULE}/state`,
    body: { enabled: false, reason: "not for this org" },
    refused: [
      { enabled: "false", reason: "r" },
      { enabled: 0, reason: "r" },
      { enabled: false },
      { enabled: false, reason: "r", extra: true },
      { enabled: false, reason: 1 },
    ],
    badIds: ["not-a-rule", "rule.Upper", "rule.x/../../auth", ID],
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

function call(c: Case, headers: Record<string, string> = {}, body?: string, id = c.id) {
  const path = c.name.replace("[id]", id ?? "");
  const req = new Request(`${ORIGIN}/api/${path}`, {
    method: "POST",
    headers: { ...SAME_ORIGIN, "content-type": "application/json", cookie: COOKIES, ...headers },
    body: body ?? JSON.stringify(c.body),
  });
  return c.handler(req, { params: Promise.resolve({ id: id ?? "" }) });
}

const sent = () => {
  const [url, init] = fetchMock.mock.calls[0] ?? [];
  return { url: String(url), init, headers: new Headers(init?.headers) };
};

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
  vi.stubEnv("API_BASE_URL", "http://api.internal:8081");
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

describe.each(CASES)("suppressdash_ac_004 — POST /api/$name", (c) => {
  test.each([
    ["an Origin of another host", { origin: "https://evil.example" }],
    ["no Origin", { origin: "" }],
    ["Sec-Fetch-Site cross-site", { "sec-fetch-site": "cross-site" }],
  ])("%s answers 403 without calling the api", async (_n, headers) => {
    const res = await call(c, headers);
    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({ error: "forbidden" });
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  test("forwards the body, the session, the CSRF cookie as x-csrf-token and X-Forwarded-For", async () => {
    answer(200, { ok: true });
    const res = await call(c, { "x-forwarded-for": "203.0.113.7, 10.0.0.2" });
    expect(res.headers.get("cache-control")).toBe("no-store");
    const { url, init, headers } = sent();
    expect(url).toBe(`http://api.internal:8081${c.api}`);
    expect(init?.method).toBe("POST");
    expect(headers.get("cookie")).toBe("cgsess=tok-sd004");
    expect(headers.get("x-csrf-token")).toBe("csrf-sd004");
    expect(headers.get("x-forwarded-for")).toBe("203.0.113.7, 10.0.0.2");
    expect(JSON.parse(String(init?.body))).toEqual(c.body);
  });

  test("without the session or the CSRF cookie, 401 without calling the api", async () => {
    for (const cookie of ["__Host-cgcsrf=csrf-sd004", "__Host-cgsess=tok-sd004"]) {
      const res = await call(c, { cookie });
      expect(res.status).toBe(401);
      expect(res.headers.get("cache-control")).toBe("no-store");
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  test("a body of another shape, or past 16 KiB, is 400 without calling the api", async () => {
    for (const body of c.refused) {
      const res = await call(c, {}, JSON.stringify(body));
      expect(res.status, JSON.stringify(body)).toBe(400);
      expect(res.headers.get("cache-control")).toBe("no-store");
    }
    const text = JSON.stringify(c.body);
    const res = await call(c, {}, text + " ".repeat(MUTATION_BODY_LIMIT + 1 - text.length));
    expect(res.status).toBe(400);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  if (c.badIds.length > 0) {
    test("an [id] of another form is 404 without calling the api", async () => {
      for (const id of c.badIds) {
        const res = await call(c, {}, undefined, id);
        expect(res.status, id).toBe(404);
        expect(res.headers.get("cache-control")).toBe("no-store");
      }
      expect(fetchMock).not.toHaveBeenCalled();
    });
  }

  test("passes the api's answers and its error codes through", async () => {
    answer(201, { suppression_id: ID });
    let res = await call(c);
    expect(res.status).toBe(201);
    expect(await res.json()).toEqual({ suppression_id: ID });
    answer(204);
    res = await call(c);
    expect(res.status).toBe(204);
    for (const [status, error] of [
      [400, "condition_not_applicable"],
      [409, "suppression_limit"],
      [409, "state_unchanged"],
      [503, "unavailable"],
    ] as const) {
      answer(status, { error });
      res = await call(c);
      expect(res.status).toBe(status);
      expect(await res.json()).toEqual({ error });
      expect(res.headers.get("cache-control")).toBe("no-store");
    }
  });
});

test("suppressdash_ac_004: the conditions sent on hold the keys given, each a string", async () => {
  const create = CASES[0] as Case;
  answer(201, { ok: true });
  const body = {
    rule_id: RULE,
    conditions: { src_ip: "10.1.2.0/24", user_name: "alice" },
    days: 90,
    reason: "r",
  };
  const res = await call(create, {}, JSON.stringify(body));
  expect(res.status).toBe(201);
  expect(JSON.parse(String(sent().init?.body))).toEqual(body);
});
