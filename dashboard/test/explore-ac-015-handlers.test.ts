// @vitest-environment node
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { POST as search } from "../app/api/events/search/route";
import { POST as timeline } from "../app/api/events/timeline/route";

// explore_ac_015 — SPEC-032 §Data contracts §8: `POST /api/events/search` and
// `POST /api/events/timeline` refuse a cross-site request without calling the api; refuse a body
// over 16 KiB or with a member the route does not take; call the api's route with the body's
// members in its query string, `Cookie: cgsess=<token>` alone and the request's
// `X-Forwarded-For`; answer the api's status and body with `no-store`; and answer 503 when the
// api does not. The handlers are the route modules under `app/api/`, which call the api with
// `fetch` at `API_BASE_URL`; `fetch` records each call.

const ORIGIN = "https://soc.example";
const SAME_ORIGIN = { origin: ORIGIN, host: "soc.example", "sec-fetch-site": "same-origin" };
const COOKIES = "theme=dark; __Host-cgsess=tok-015; __Host-cgcsrf=csrf-015";
const AGENT = "3f2b8c1e-5a4d-4e6f-9a7b-1c2d3e4f5a6b";
const FROM = "2026-11-03T10:00:00.000Z";
const TO = "2026-11-03T11:00:00.000Z";

type Handler = (req: Request) => Promise<Response>;

interface Case {
  name: string;
  handler: Handler;
  api: string;
  /** A body with every member the route takes. */
  body: Record<string, unknown>;
  /** The query string the api receives for it, as its pairs. */
  pairs: [string, string][];
  /** A member of the other route that this one does not take. */
  foreign: string;
}

const CASES: Case[] = [
  {
    name: "events/search",
    handler: search,
    api: "/v1/events",
    body: {
      from: FROM,
      to: TO,
      agent_id: AGENT,
      class_uid: ["1007", 3002],
      image: "winword.exe",
      parent_image: "explorer.exe",
      ip: "10.0.0.0/8",
      port: 443,
      process_uid: "uid-1",
      logon_type_id: "3",
      user_uid: "S-1-5-21-1-2-3-1001",
      user_name: "alice",
      user_domain: "CORP",
      limit: 100,
      cursor: "eyJ0IjoieCJ9",
    },
    pairs: [
      ["from", FROM],
      ["to", TO],
      ["agent_id", AGENT],
      ["class_uid", "1007"],
      ["class_uid", "3002"],
      ["image", "winword.exe"],
      ["parent_image", "explorer.exe"],
      ["ip", "10.0.0.0/8"],
      ["port", "443"],
      ["process_uid", "uid-1"],
      ["logon_type_id", "3"],
      ["user_uid", "S-1-5-21-1-2-3-1001"],
      ["user_name", "alice"],
      ["user_domain", "CORP"],
      ["limit", "100"],
      ["cursor", "eyJ0IjoieCJ9"],
    ],
    foreign: "mode",
  },
  {
    name: "events/timeline",
    handler: timeline,
    api: "/v1/events/timeline",
    body: { agent_id: AGENT, from: FROM, to: TO, limit: "500", cursor: "eyJ0IjoieCJ9" },
    pairs: [
      ["agent_id", AGENT],
      ["from", FROM],
      ["to", TO],
      ["limit", "500"],
      ["cursor", "eyJ0IjoieCJ9"],
    ],
    foreign: "image",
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
  const req = new Request(`${ORIGIN}/api/${c.name}`, {
    method: "POST",
    headers: { ...SAME_ORIGIN, "content-type": "application/json", cookie: COOKIES, ...headers },
    body: body ?? JSON.stringify(c.body),
  });
  return c.handler(req);
}

const sent = () => {
  const [url, init] = fetchMock.mock.calls[0] ?? [];
  return { url: new URL(String(url)), init, headers: new Headers(init?.headers) };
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

describe.each(CASES)("explore_ac_015 — POST /api/$name", (c) => {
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
    expect(fetchMock).not.toHaveBeenCalled();
  });

  test.each([
    ["a body over 16 KiB", () => JSON.stringify(c.body) + " ".repeat(16 * 1024)],
    ["a member the route does not take", () => JSON.stringify({ ...c.body, [c.foreign]: "x" })],
    ["an unknown member", () => JSON.stringify({ ...c.body, sql: "1" })],
    ["a body that is not JSON", () => "from=x"],
    ["an array", () => JSON.stringify([c.body])],
    ["a member of the wrong type", () => JSON.stringify({ ...c.body, from: { at: FROM } })],
    ["a null member", () => JSON.stringify({ ...c.body, to: null })],
    // §8: `class_uid` is an array.
    ["a class_uid that is not an array", () => JSON.stringify({ ...c.body, class_uid: "1007" })],
  ])("%s answers 400 without calling the api", async (_n, body) => {
    const res = await call(c, {}, body());
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error: "bad_request" });
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  // §8 refuses a body by what it holds: a JSON object of the route's members, whatever its media
  // type says.
  test("a JSON object sent as another media type calls the api", async () => {
    answer(200, { items: [], next_cursor: null });
    const res = await call(c, { "content-type": "text/plain" });
    expect(res.status).toBe(200);
    expect([...sent().url.searchParams.entries()].sort()).toEqual([...c.pairs].sort());
  });

  test("calls the api's route with the members in its query string, the session alone and the client's address", async () => {
    answer(200, { items: [], next_cursor: null });
    const res = await call(c, { "x-forwarded-for": "203.0.113.7, 10.0.0.2" });
    expect(res.status).toBe(200);
    const { url, init, headers } = sent();
    expect(`${url.origin}${url.pathname}`).toBe(`http://api.internal:8081${c.api}`);
    expect([...url.searchParams.entries()].sort()).toEqual([...c.pairs].sort());
    expect(init?.method ?? "GET").toBe("GET");
    expect(init?.body ?? null).toBeNull();
    expect(headers.get("cookie")).toBe("cgsess=tok-015");
    expect(headers.get("x-forwarded-for")).toBe("203.0.113.7, 10.0.0.2");
    expect(headers.has("x-csrf-token")).toBe(false);
  });

  test("sends no X-Forwarded-For when the request carries none", async () => {
    answer(200, { items: [], next_cursor: null });
    await call(c);
    expect(sent().headers.has("x-forwarded-for")).toBe(false);
  });

  test.each([
    [200, { items: [{ event_id: "e" }], next_cursor: "c" }],
    [400, { error: "range_too_wide" }],
    [401, { error: "unauthorized" }],
    [403, { error: "forbidden" }],
    [422, { error: "too_many_rows" }],
    [422, { error: "timeout" }],
    [429, { error: "busy" }],
    [429, { error: "rate_limited" }],
    [500, { error: "internal" }],
    [503, { error: "unavailable" }],
  ])("answers the api's %i and its body with no-store", async (status, body) => {
    answer(status, body);
    const res = await call(c);
    expect(res.status).toBe(status);
    expect(await res.json()).toEqual(body);
    expect(res.headers.get("cache-control")).toBe("no-store");
  });

  // §8: the handler's own answers are the 403, the 400 and the 503 alone; any answer of the api is
  // passed on with its status and its body, one that is not a JSON object as text.
  test.each([
    [502, "<html>bad gateway</html>", "text/html"],
    [200, "[1]", "application/json"],
    [500, "", "text/plain"],
  ])(
    "answers the api's %i whose body is not a JSON object with that body, as text",
    async (status, text, type) => {
      fetchMock.mockResolvedValue(
        new Response(text === "" ? null : text, { status, headers: { "content-type": type } }),
      );
      const res = await call(c);
      expect(res.status).toBe(status);
      expect(await res.text()).toBe(text);
      expect(res.headers.get("content-type")).toBe("text/plain; charset=utf-8");
      expect(res.headers.get("cache-control")).toBe("no-store");
    },
  );

  test("answers 503 when the api does not answer", async () => {
    fetchMock.mockRejectedValue(new TypeError("fetch failed"));
    const res = await call(c);
    expect(res.status).toBe(503);
    expect(await res.json()).toEqual({ error: "unavailable" });
    expect(res.headers.get("cache-control")).toBe("no-store");
  });
});
