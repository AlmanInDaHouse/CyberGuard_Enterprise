// @vitest-environment node
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import * as alertRoute from "../app/api/alerts/[id]/command-lines/route";
import * as eventRoute from "../app/api/events/[id]/command-line/route";
import * as incidentRoute from "../app/api/incidents/[id]/command-lines/route";

// cmdview_ac_012 (SPEC-041 §Operational §6): the three handlers. Another site is 403 and no session
// 401; the api gets the session and `X-Forwarded-For` alone; its refusals pass by status and code;
// `HEAD` is 405; every answer is `no-store`.

const ORIGIN = "https://soc.example";
const ID = "3f2b8c1e-5a4d-4e6f-9a7b-000000000001";
const AGENT = "22222222-2222-4222-8222-222222222222";
const COOKIES = "theme=dark; __Host-cgsess=tok-line; __Host-cgcsrf=csrf-line";
const QUERY = new URLSearchParams({
  agent_id: AGENT,
  event_time: "2026-12-26 10:00:01.123456789",
}).toString();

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

const LINE = {
  agent_id: AGENT,
  event_id: ID,
  event_time: "2026-12-26 10:00:01.123456789",
  state: "line",
  command_line: "tool.exe --a",
  redacted: false,
  possibly_truncated: false,
};

type Route = {
  GET: (req: Request, ctx: { params: Promise<{ id: string }> }) => Promise<Response>;
  HEAD?: () => Response;
};

describe.each<[string, Route, string, string, unknown]>([
  [
    "an alert's lines",
    alertRoute,
    `/api/alerts/${ID}/command-lines`,
    `/v1/alerts/${ID}/command-lines`,
    { items: [LINE], more: false },
  ],
  [
    "an incident's lines",
    incidentRoute,
    `/api/incidents/${ID}/command-lines`,
    `/v1/incidents/${ID}/command-lines`,
    { items: [LINE], more: true },
  ],
  [
    "an event's line",
    eventRoute,
    `/api/events/${ID}/command-line?${QUERY}`,
    `/v1/events/${ID}/command-line?${QUERY}`,
    LINE,
  ],
])("cmdview_ac_012 — %s", (_name, route, path, apiPath, body) => {
  const get = (headers: Record<string, string> = {}, id = ID) =>
    route.GET(
      new Request(`${ORIGIN}${path}`, {
        headers: {
          host: "soc.example",
          "sec-fetch-site": "same-origin",
          "user-agent": "a browser",
          cookie: COOKIES,
          ...headers,
        },
      }),
      { params: Promise.resolve({ id }) },
    );
  const noStore = (res: Response) => expect(res.headers.get("cache-control")).toBe("no-store");

  test("cmdview_ac_012: the api gets the session and X-Forwarded-For alone, and its answer passes", async () => {
    answer(200, body);
    const res = await get({ "x-forwarded-for": "203.0.113.7" });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual(body);
    noStore(res);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0] ?? [];
    expect(String(url)).toBe(`http://api.internal:8081${apiPath}`);
    expect(init?.method ?? "GET").toBe("GET");
    expect(init?.cache).toBe("no-store");
    expect([...new Headers(init?.headers)].sort()).toEqual([
      ["cookie", "cgsess=tok-line"],
      ["x-forwarded-for", "203.0.113.7"],
    ]);
  });

  test("cmdview_ac_012: another site is 403, no session 401, another id 404, and no api is asked", async () => {
    for (const site of ["cross-site", "same-site", "none"]) {
      const res = await get({ "sec-fetch-site": site });
      expect(res.status, site).toBe(403);
      noStore(res);
    }
    const none = await get({ cookie: "theme=dark" });
    expect(none.status).toBe(401);
    noStore(none);
    const other = await get({}, "../users");
    expect(other.status).toBe(404);
    noStore(other);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  test("cmdview_ac_012: the api's refusals pass by status and code alone, any other failure is 502", async () => {
    for (const [status, error] of [
      [400, "bad_request"],
      [401, "unauthorized"],
      [403, "forbidden"],
      [404, "not_found"],
      [429, "rate_limited"],
      [503, "unavailable"],
    ] as const) {
      answer(status, { error, command_line: "not passed on" });
      const res = await get();
      expect(res.status).toBe(status);
      expect(await res.json()).toEqual({ error });
      noStore(res);
    }
    answer(500, { error: "internal", command_line: "not passed on" });
    const failed = await get();
    expect(failed.status).toBe(502);
    expect(await failed.json()).toEqual({ error: "upstream" });
    noStore(failed);
    fetchMock.mockRejectedValue(new TypeError("fetch failed"));
    const silent = await get();
    expect(silent.status).toBe(503);
    noStore(silent);
  });

  test("cmdview_ac_012: a HEAD is 405, and no api is asked", () => {
    // Next answers it with the GET of a route that exports none, and that look is an audit row.
    const res = route.HEAD?.();
    expect(res?.status).toBe(405);
    expect(res?.headers.get("allow")).toBe("GET");
    expect(res?.headers.get("cache-control")).toBe("no-store");
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("cmdview_ac_012 — an event's query", () => {
  test("cmdview_ac_012: what the query holds goes to the api as it came, which refuses it", async () => {
    const twice = `${QUERY}&agent_id=${AGENT}&org_id=other`;
    answer(400, { error: "bad_request" });
    const res = await eventRoute.GET(
      new Request(`${ORIGIN}/api/events/${ID}/command-line?${twice}`, {
        headers: { cookie: COOKIES },
      }),
      { params: Promise.resolve({ id: ID }) },
    );
    expect(res.status).toBe(400);
    expect(String(fetchMock.mock.calls[0]?.[0])).toBe(
      `http://api.internal:8081/v1/events/${ID}/command-line?${twice}`,
    );
  });
});
