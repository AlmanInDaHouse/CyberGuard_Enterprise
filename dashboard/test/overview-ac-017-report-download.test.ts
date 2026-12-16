// @vitest-environment node
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { GET } from "../app/api/reports/period/route";

// overview_ac_017 (SPEC-033 §Operational §4): the period report's download,
// `GET /api/reports/period?from=&to=`. Without a session cookie, 401; malformed dates, 400
// without calling the api; the api is called with the session cookie alone and the request's
// `X-Forwarded-For`; its PDF is streamed as an attachment under its file name; its 400, 401 and
// 503 pass through, another answer is 502, and no answer is 503.

const ORIGIN = "https://soc.example";
const COOKIES = "theme=dark; __Host-cgsess=tok-rp; __Host-cgcsrf=csrf-rp";

const fetchMock = vi.fn(async (_url: URL | string, _init?: RequestInit) => new Response(null));

function call(query: string, headers: Record<string, string> = {}) {
  return GET(
    new Request(`${ORIGIN}/api/reports/period${query}`, {
      method: "GET",
      headers: { cookie: COOKIES, ...headers },
    }),
  );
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

describe("overview_ac_017 — GET /api/reports/period", () => {
  test("streams the api's PDF as an attachment under its file name, no-store", async () => {
    let upstream: ReadableStreamDefaultController<Uint8Array> | undefined;
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        upstream = controller;
        controller.enqueue(new TextEncoder().encode("%PDF-1.3 first,"));
      },
    });
    fetchMock.mockResolvedValue(
      new Response(body, { status: 200, headers: { "content-type": "application/pdf" } }),
    );
    const res = await Promise.race([
      call("?from=2026-11-01&to=2026-11-30"),
      new Promise<never>((_, reject) =>
        setTimeout(() => reject(new Error("the handler waited for the whole body")), 2000),
      ),
    ]);
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toBe("application/pdf");
    expect(res.headers.get("content-disposition")).toBe(
      'attachment; filename="cyberguard-period-report-2026-11-01-to-2026-11-30.pdf"',
    );
    expect(res.headers.get("cache-control")).toBe("no-store");
    const reader = (res.body as ReadableStream<Uint8Array>).getReader();
    const decoder = new TextDecoder();
    expect(decoder.decode((await reader.read()).value)).toBe("%PDF-1.3 first,");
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

  test("calls the api's route with the two dates, the session alone and the client's address", async () => {
    fetchMock.mockResolvedValue(new Response("%PDF", { status: 200 }));
    await call("?from=2026-11-01&to=2026-11-30&stale_minutes=60&extra=1", {
      "x-forwarded-for": "203.0.113.7, 10.0.0.2",
    });
    const { url, init, headers } = sent();
    expect(url).toBe("http://api.internal:8081/v1/reports/period?from=2026-11-01&to=2026-11-30");
    expect(init?.method ?? "GET").toBe("GET");
    expect(headers.get("cookie")).toBe("cgsess=tok-rp");
    expect(headers.get("x-forwarded-for")).toBe("203.0.113.7, 10.0.0.2");
    expect(headers.has("x-csrf-token")).toBe(false);
  });

  test("sends no X-Forwarded-For when the request carries none", async () => {
    fetchMock.mockResolvedValue(new Response("%PDF", { status: 200 }));
    await call("?from=2026-11-01&to=2026-11-30");
    expect(sent().headers.has("x-forwarded-for")).toBe(false);
  });

  test.each([
    ["no session", "__Host-cgcsrf=csrf-rp"],
    ["a session that is not a token", "__Host-cgsess=a%0Ab"],
  ])("%s answers 401 without calling the api", async (_n, cookie) => {
    const res = await call("?from=2026-11-01&to=2026-11-30", { cookie });
    expect(res.status).toBe(401);
    expect(await res.json()).toEqual({ error: "unauthorized" });
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  test.each([
    ["no dates", ""],
    ["one date alone", "?from=2026-11-01"],
    ["a date of another shape", "?from=2026-11-1&to=2026-11-30"],
    ["a date that is no calendar date", "?from=2026-02-30&to=2026-03-01"],
    ["a path", "?from=../../v1/auth/logout&to=2026-11-30"],
    ["a repeated date", "?from=2026-11-01&from=2026-11-02&to=2026-11-30"],
  ])("%s answers 400 without calling the api", async (_n, query) => {
    const res = await call(query);
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error: "bad_request" });
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  test("passes the api's 400, 401 and 503 through, answers 502 otherwise and 503 with no answer", async () => {
    for (const [status, error] of [
      [400, "bad_request"],
      [401, "unauthorized"],
      [503, "unavailable"],
    ] as const) {
      fetchMock.mockResolvedValueOnce(
        new Response(JSON.stringify({ error, detail: "not passed on" }), { status }),
      );
      const res = await call("?from=2026-11-01&to=2026-11-30");
      expect(res.status).toBe(status);
      expect(await res.json()).toEqual({ error });
      expect(res.headers.get("cache-control")).toBe("no-store");
    }
    for (const status of [403, 404, 500, 302]) {
      fetchMock.mockResolvedValueOnce(new Response(null, { status }));
      const res = await call("?from=2026-11-01&to=2026-11-30");
      expect(res.status).toBe(502);
      expect(await res.json()).toEqual({ error: "upstream" });
    }
    fetchMock.mockRejectedValueOnce(new TypeError("fetch failed"));
    const res = await call("?from=2026-11-01&to=2026-11-30");
    expect(res.status).toBe(503);
    expect(await res.json()).toEqual({ error: "unavailable" });
  });
});
