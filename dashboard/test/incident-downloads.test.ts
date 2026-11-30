// @vitest-environment node
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { GET as forensicExport } from "../app/api/incidents/[id]/forensic-export/route";
import { GET as report } from "../app/api/incidents/[id]/report/route";

// SPEC-026 §Operational §9, phase 2: an incident's forensic export and report are downloaded
// through handlers on the dashboard's origin that stream the api's answer. A page's server
// read forwards the session cookie alone (SPEC-009's second Amendment 2026-10-15, item 6); the
// export and the report, reads that record a source address, also forward `X-Forwarded-For`,
// as the login does (item 5). They send no CSRF token: the api's reads take none. `fetch`
// records each call to the api at `API_BASE_URL`.

const ORIGIN = "https://soc.example";
const COOKIES = "theme=dark; __Host-cgsess=tok-dl; __Host-cgcsrf=csrf-dl";
const ID = "3f2b8c1e-5a4d-4e6f-9a7b-1c2d3e4f5a6b";

type Handler = (req: Request, ctx: { params: Promise<{ id: string }> }) => Promise<Response>;

const CASES = [
  {
    name: "forensic-export",
    handler: forensicExport as Handler,
    api: `/v1/incidents/${ID}/forensic-export`,
    type: "application/json; charset=utf-8",
    filename: `incident-${ID}-forensic-export.json`,
  },
  {
    name: "report",
    handler: report as Handler,
    api: `/v1/incidents/${ID}/report`,
    type: "application/pdf",
    filename: `incident-${ID}-report.pdf`,
  },
];

const fetchMock = vi.fn(async (_url: URL | string, _init?: RequestInit) => new Response(null));

function call(handler: Handler, headers: Record<string, string> = {}, id = ID) {
  const req = new Request(`${ORIGIN}/api/incidents/${id}/x`, {
    method: "GET",
    headers: { cookie: COOKIES, ...headers },
  });
  return handler(req, { params: Promise.resolve({ id }) });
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

describe.each(CASES)("GET /api/incidents/[id]/$name", (c) => {
  test("streams the api's answer as an attachment, no-store", async () => {
    // The api's body: a first chunk, then nothing until the test sends the rest. A handler
    // that read the whole body before answering would not answer.
    let upstream: ReadableStreamDefaultController<Uint8Array> | undefined;
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        upstream = controller;
        controller.enqueue(new TextEncoder().encode("first,"));
      },
    });
    fetchMock.mockResolvedValue(
      new Response(body, { status: 200, headers: { "content-type": c.type } }),
    );
    const res = await Promise.race([
      call(c.handler, { "x-forwarded-for": "203.0.113.7, 10.0.0.2" }),
      new Promise<never>((_, reject) =>
        setTimeout(() => reject(new Error("the handler waited for the whole body")), 2000),
      ),
    ]);
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toBe(c.type);
    expect(res.headers.get("content-disposition")).toBe(`attachment; filename="${c.filename}"`);
    expect(res.headers.get("cache-control")).toBe("no-store");
    const reader = (res.body as ReadableStream<Uint8Array>).getReader();
    const decoder = new TextDecoder();
    const first = await reader.read();
    expect(decoder.decode(first.value)).toBe("first,");
    upstream?.enqueue(new TextEncoder().encode("second"));
    upstream?.close();
    let rest = "";
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      rest += decoder.decode(value);
    }
    expect(rest).toBe("second");
  });

  test("calls the api's route with the session alone and the client's address", async () => {
    fetchMock.mockResolvedValue(new Response("{}", { status: 200 }));
    await call(c.handler, { "x-forwarded-for": "203.0.113.7, 10.0.0.2" });
    const { url, init, headers } = sent();
    expect(url).toBe(`http://api.internal:8081${c.api}`);
    expect(init?.method ?? "GET").toBe("GET");
    expect(headers.get("cookie")).toBe("cgsess=tok-dl");
    expect(headers.get("x-forwarded-for")).toBe("203.0.113.7, 10.0.0.2");
    expect(headers.has("x-csrf-token")).toBe(false);
  });

  test("sends no X-Forwarded-For when the request carries none", async () => {
    fetchMock.mockResolvedValue(new Response("{}", { status: 200 }));
    await call(c.handler);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(sent().headers.has("x-forwarded-for")).toBe(false);
  });

  test.each([
    ["no session", "__Host-cgcsrf=csrf-dl"],
    ["a session that is not a token", "__Host-cgsess=a%0Ab"],
  ])("%s answers 401 without calling the api", async (_n, cookie) => {
    const res = await call(c.handler, { cookie });
    expect(res.status).toBe(401);
    expect(await res.json()).toEqual({ error: "unauthorized" });
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  test.each([
    ["not a UUID", "not-a-uuid"],
    ["a path", "../../auth/logout"],
    ["a UUID and a path", `${ID}/x`],
  ])("an id that is %s answers 404 without calling the api", async (_n, id) => {
    const res = await call(c.handler, {}, id);
    expect(res.status).toBe(404);
    expect(await res.json()).toEqual({ error: "not_found" });
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  test("passes the api's refusals through, and answers 502 or 503 otherwise", async () => {
    for (const [status, error] of [
      [400, "bad_request"],
      [401, "unauthorized"],
      [403, "forbidden"],
      [404, "not_found"],
      [503, "unavailable"],
    ] as const) {
      fetchMock.mockResolvedValueOnce(
        new Response(JSON.stringify({ error, detail: "not passed on" }), { status }),
      );
      const res = await call(c.handler);
      expect(res.status).toBe(status);
      expect(await res.json()).toEqual({ error });
      expect(res.headers.get("cache-control")).toBe("no-store");
      expect(res.headers.get("content-disposition")).toBeNull();
    }

    fetchMock.mockResolvedValueOnce(new Response("oops", { status: 500 }));
    let res = await call(c.handler);
    expect(res.status).toBe(502);
    expect(await res.json()).toEqual({ error: "upstream" });

    fetchMock.mockRejectedValueOnce(new TypeError("fetch failed"));
    res = await call(c.handler);
    expect(res.status).toBe(503);
    expect(await res.json()).toEqual({ error: "unavailable" });
    expect(res.headers.get("cache-control")).toBe("no-store");
  });
});
