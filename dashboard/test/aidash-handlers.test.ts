// @vitest-environment node
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { GET as agent } from "../app/api/ai/agents/[id]/route";
import * as copyRoute from "../app/api/ai/copies/[id]/route";
import { POST as copies } from "../app/api/ai/copies/route";
import { POST as marks } from "../app/api/ai/marks/route";
import { POST as price } from "../app/api/ai/price/route";
import { POST as turn } from "../app/api/ai/switch/route";

// aidash_handlers — SPEC-039 §Operational §10, as the dashboard's other handlers: each refuses a
// cross-site request, sends the session alone (and the CSRF token on a mutation), and answers
// `no-store`. The marks are 1 to 100 pairs of ids.

const ORIGIN = "https://soc.example";
const SAME_ORIGIN = { origin: ORIGIN, host: "soc.example", "sec-fetch-site": "same-origin" };
const COOKIES = "theme=dark; __Host-cgsess=tok-ai; __Host-cgcsrf=csrf-ai";
const id = (n: number) => `3f2b8c1e-5a4d-4e6f-9a7b-${String(n).padStart(12, "0")}`;
const pairs = (n: number) => Array.from({ length: n }, (_v, i) => `${id(0)}.${id(i)}`);

const fetchMock = vi.fn(async (_url: URL | string, _init?: RequestInit) => new Response(null));
const answer = (status: number, body: unknown) =>
  fetchMock.mockImplementation(async () => Response.json(body, { status }));

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
  vi.stubEnv("API_BASE_URL", "http://api.internal:8081");
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

const post = (path: string, body: unknown, headers: Record<string, string> = {}) =>
  new Request(`${ORIGIN}${path}`, {
    method: "POST",
    headers: { ...SAME_ORIGIN, "content-type": "application/json", cookie: COOKIES, ...headers },
    body: JSON.stringify(body),
  });
const read = (path: string, headers: Record<string, string> = {}) =>
  new Request(`${ORIGIN}${path}`, {
    headers: { host: "soc.example", "sec-fetch-site": "same-origin", cookie: COOKIES, ...headers },
  });
const withId = (value: string) => ({ params: Promise.resolve({ id: value }) });
const sent = () => {
  const [url, init] = fetchMock.mock.calls[0] ?? [];
  return { url: String(url), init, headers: new Headers(init?.headers) };
};

describe("aidash_handlers — the marks", () => {
  test("aidash_handlers (the marks): 100 pairs go in the api's query, with the session alone", async () => {
    answer(200, { marks: [] });
    const res = await marks(post("/api/ai/marks", { pairs: pairs(100) }));
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ marks: [] });
    expect(res.headers.get("cache-control")).toBe("no-store");
    const { url, init, headers } = sent();
    expect(url).toBe(`http://api.internal:8081/v1/ai/marks?pairs=${pairs(100).join(",")}`);
    expect(init?.method ?? "GET").toBe("GET");
    expect(headers.get("cookie")).toBe("cgsess=tok-ai");
    expect(headers.get("x-csrf-token")).toBeNull();
  });

  test("aidash_handlers (the marks): any other body is 400, and reaches no api", async () => {
    for (const body of [
      {},
      [],
      null,
      { pairs: [] },
      { pairs: pairs(101) },
      { pairs: pairs(1)[0] },
      { pairs: [7] },
      { pairs: [id(1)] },
      { pairs: [`${id(1)}.${id(2)}&x=1`] },
      { pairs: [`${id(1)},${id(2)}`] },
      { pairs: pairs(1), org: "other" },
    ]) {
      const res = await marks(post("/api/ai/marks", body));
      expect(res.status, JSON.stringify(body)).toBe(400);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  test("aidash_handlers (the marks): cross-site is 403, no session 401, no answer 503", async () => {
    const body = { pairs: pairs(1) };
    const cross = await marks(post("/api/ai/marks", body, { "sec-fetch-site": "cross-site" }));
    expect(cross.status).toBe(403);
    expect((await marks(post("/api/ai/marks", body, { cookie: "x=1" }))).status).toBe(401);
    expect(fetchMock).not.toHaveBeenCalled();
    fetchMock.mockRejectedValue(new TypeError("fetch failed"));
    expect((await marks(post("/api/ai/marks", body))).status).toBe(503);
    answer(503, { error: "ai_unavailable", detail: "not passed on" });
    const res = await marks(post("/api/ai/marks", body));
    expect(res.status).toBe(503);
    expect(await res.json()).toEqual({ error: "ai_unavailable" });
  });
});

describe.each([
  ["a copy", copyRoute.GET, "/api/ai/copies", "/v1/ai/copies/ID"],
  ["a computer", agent, "/api/ai/agents", "/v1/agents/ID/ai"],
] as const)("aidash_handlers — %s", (_name, handler, path, api) => {
  test("aidash_handlers (a read): the session, X-Forwarded-For and no-store", async () => {
    answer(200, { state: "waiting" });
    const res = await handler(
      read(`${path}/${id(1)}`, { "x-forwarded-for": "203.0.113.7" }),
      withId(id(1)),
    );
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ state: "waiting" });
    expect(res.headers.get("cache-control")).toBe("no-store");
    const { url, headers } = sent();
    expect(url).toBe(`http://api.internal:8081${api.replace("ID", id(1))}`);
    expect(headers.get("cookie")).toBe("cgsess=tok-ai");
    expect(headers.get("x-forwarded-for")).toBe("203.0.113.7");
  });

  test("aidash_handlers (a read): another site 403, no session 401, another id 404, none calling the api", async () => {
    const at = `${path}/${id(1)}`;
    const cross = await handler(read(at, { "sec-fetch-site": "cross-site" }), withId(id(1)));
    expect(cross.status).toBe(403);
    expect((await handler(read(at, { cookie: "x=1" }), withId(id(1)))).status).toBe(401);
    expect((await handler(read(at), withId("../users"))).status).toBe(404);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  test("aidash_handlers (a read): the api's refusals by their status and code, a failure 502", async () => {
    for (const [status, error] of [
      [403, "forbidden"],
      [404, "not_found"],
      [503, "ai_unavailable"],
    ] as const) {
      answer(status, { error, more: "not passed on" });
      const res = await handler(read(`${path}/${id(1)}`), withId(id(1)));
      expect(res.status).toBe(status);
      expect(await res.json()).toEqual({ error });
    }
    answer(500, { error: "internal" });
    expect((await handler(read(`${path}/${id(1)}`), withId(id(1)))).status).toBe(502);
  });
});

describe("aidash_handlers — a HEAD on a copy", () => {
  // Next answers a HEAD with the GET of a route that exports none, and that read is an audit row.
  test("aidash_handlers (a HEAD): 405, and no api is asked", () => {
    const { HEAD } = copyRoute as { HEAD?: () => Response };
    const res = HEAD?.();
    expect(res?.status).toBe(405);
    expect(res?.headers.get("allow")).toBe("GET");
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe.each([
  {
    name: "switch",
    handler: turn,
    api: "/v1/ai/triage/switch",
    bodies: [
      { on: false },
      {
        on: true,
        address: "https://ai.example.test/v1/rate",
        model: "clef-flash-1",
        data_version: 1,
        form_version: 1,
        time_zone: "Europe/Madrid",
        totp_code: "123456",
      },
    ],
    refused: [
      {},
      { on: "true" },
      { on: true, data_version: "1" },
      { on: true, code: "123456" },
      { on: false, org: "other" },
    ],
    success: [200, { on: true, at: "2027-01-26T10:00:00.000Z" }] as const,
  },
  {
    name: "price",
    handler: price,
    api: "/v1/ai/triage/price",
    bodies: [
      { input_per_million: "0.04", output_per_million: "0", currency: "USD", notice_amount: "50" },
      { input_per_million: "0.04", output_per_million: "0", currency: "USD", notice_amount: null },
    ],
    refused: [
      {},
      { input_per_million: 0.04, output_per_million: "0", currency: "USD", notice_amount: null },
    ],
    success: [200, { currency: "USD" }] as const,
  },
  {
    name: "copies",
    handler: copies,
    api: "/v1/ai/copies",
    bodies: [{ agent_id: id(1), event_id: id(2) }],
    refused: [{ event_id: id(2) }, { agent_id: id(1), event_id: 2 }],
    success: [202, { request_id: id(3) }] as const,
  },
])("aidash_handlers — POST /api/ai/$name", ({ name, handler, api, bodies, refused, success }) => {
  test("aidash_handlers (a mutation): each body goes on with the session and the CSRF token", async () => {
    for (const body of bodies) {
      fetchMock.mockReset();
      answer(success[0], success[1]);
      const res = await handler(post(`/api/ai/${name}`, body));
      expect(res.status).toBe(success[0]);
      expect(await res.json()).toEqual(success[1]);
      const { url, init, headers } = sent();
      expect(url).toBe(`http://api.internal:8081${api}`);
      expect(headers.get("x-csrf-token")).toBe("csrf-ai");
      expect(headers.get("cookie")).toBe("cgsess=tok-ai");
      expect(JSON.parse(String(init?.body))).toEqual(body);
    }
  });

  test("aidash_handlers (a mutation): another body 400, cross-site 403, no CSRF cookie 401", async () => {
    for (const body of refused) {
      expect((await handler(post(`/api/ai/${name}`, body))).status).toBe(400);
    }
    const body = bodies[0];
    const cross = post(`/api/ai/${name}`, body, { origin: "https://evil.example" });
    expect((await handler(cross)).status).toBe(403);
    const half = post(`/api/ai/${name}`, body, { cookie: "__Host-cgsess=tok-ai" });
    expect((await handler(half)).status).toBe(401);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  test("aidash_handlers (a mutation): the api's 409 keeps its code", async () => {
    answer(409, { error: "changed" });
    const res = await handler(post(`/api/ai/${name}`, bodies[0]));
    expect(res.status).toBe(409);
    expect(await res.json()).toEqual({ error: "changed" });
  });
});
