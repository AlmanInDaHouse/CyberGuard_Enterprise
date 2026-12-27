import dns from "node:dns";
import { once } from "node:events";
import { type AddressInfo, type Server, type Socket, createServer } from "node:net";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { RateRequest } from "../../src/link/index.js";
import { SenderSilentError, httpSender } from "../../src/reader/sender-link.js";

// What the reader knows of a text when its sender says nothing: whether it left. A copy says that a text
// was sent unless it is sure that it was not (SPEC-039 §Operational §10).

const REQUEST: RateRequest = {
  set: "triage-1",
  class: "process",
  address: "https://vendor.test/v1",
  model: "test-model",
  data_version: 1,
  text: "a text",
};

let server: Server | null = null;
afterEach(async () => {
  vi.restoreAllMocks();
  server?.close();
  server = null;
});

type Does = (socket: Socket) => void;
/** A sender that does so with each connection. Returns its address. */
async function senderThat(does: Does): Promise<string> {
  server = createServer(does).listen(0, "127.0.0.1");
  await once(server, "listening");
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}
const silence = async (url: string): Promise<SenderSilentError> => {
  const said = await httpSender(url, { rateMs: 300 })
    .rate(REQUEST)
    .then(
      () => null,
      (err: unknown) => err,
    );
  expect(said).toBeInstanceOf(SenderSilentError);
  return said as SenderSilentError;
};

describe("triage_ac_014 (a text whose sender says nothing)", () => {
  it("triage_ac_014 (nobody listens there): it never left", async () => {
    const url = await senderThat(() => {});
    server?.close();
    if (server) await once(server, "close");
    expect(await silence(url)).toMatchObject({ code: "ECONNREFUSED", left: false });
  });

  it("triage_ac_014 (its name is not found): it never left", async () => {
    vi.spyOn(dns, "lookup").mockImplementation(((name: string, ...rest: unknown[]) => {
      const done = rest.at(-1) as (err: Error) => void;
      done(
        Object.assign(new Error("no"), {
          code: "ENOTFOUND",
          syscall: "getaddrinfo",
          hostname: name,
        }),
      );
    }) as never);
    expect(await silence("http://ai-out.test:8080")).toMatchObject({
      code: "ENOTFOUND",
      left: false,
    });
  });

  it("triage_ac_014 (its name has several addresses, and nobody listens at any): it never left", async () => {
    const url = await senderThat(() => {});
    server?.close();
    if (server) await once(server, "close");
    vi.spyOn(dns, "lookup").mockImplementation(((_: string, ...rest: unknown[]) => {
      const done = rest.at(-1) as (err: null, all: { address: string; family: number }[]) => void;
      done(null, [
        { address: "127.0.0.1", family: 4 },
        { address: "127.0.0.2", family: 4 },
      ]);
    }) as never);
    expect(await silence(`http://ai-out.test:${new URL(url).port}`)).toMatchObject({ left: false });
  });

  it.each([
    ["the connection was not made in time", { code: "UND_ERR_CONNECT_TIMEOUT" }, false],
    [
      "one address refused it and another took it",
      new AggregateError([
        { code: "ECONNREFUSED", syscall: "connect" },
        { code: "ECONNRESET", syscall: "read" },
      ]),
      true,
    ],
    ["Node says no more than that it failed", undefined, true],
  ])("triage_ac_014 (%s): whether it left", async (_, cause, left) => {
    vi.spyOn(globalThis, "fetch").mockRejectedValue(new TypeError("fetch failed", { cause }));
    expect(await silence("http://ai-out.test:8080")).toMatchObject({ left });
  });

  it.each<[string, Does]>([
    ["takes it and dies", (socket) => void socket.once("data", () => socket.destroy())],
    ["takes it and says nothing", () => {}],
    [
      "answers something else",
      (socket) =>
        void socket.once("data", () => socket.end("HTTP/1.1 500 No\r\nContent-Length: 0\r\n\r\n")),
    ],
  ])("triage_ac_014 (a sender that %s): it may have left", async (_, does) => {
    expect(await silence(await senderThat(does))).toMatchObject({ left: true });
  });
});
