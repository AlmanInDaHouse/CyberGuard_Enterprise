import { once } from "node:events";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import type { IncomingMessage, ServerResponse } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import { type AddressInfo, type Socket, createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { testPki } from "./tls-pki.js";

// The vendor of the tests (SPEC-039 §Acceptance criteria): an HTTPS server on the loopback with
// its own certificate authority. It answers SPEC-038's form, records each request, and fails in
// each way of §Operational §5 when it is told to.
//
//   const vendor = await startVendor();
//   vendor.answer((request) => ({ takes_secrets: 0.9 }));       // the other questions say 0.1
//   vendor.fail({ kind: "status", status: 429, retryAfter: "7" });
//   vendor.heal();
//   vendor.texts                                                 // what it was sent, in order
//   await vendor.close();

/** One request as it arrived. */
export interface VendorRequest {
  /** When its body had arrived, `performance.now()`. */
  at: number;
  method: string;
  path: string;
  /** Names and values as written on the wire, in order. */
  headers: [string, string][];
  body: string;
  /** The body's `model` and `state`, and the ids of its questions; empty when it is not JSON. */
  model: string;
  text: string;
  asked: string[];
}

export type VendorFailure =
  /** The connection is taken and the request read, and nothing is ever said. */
  | { kind: "silent" }
  /** TLS begins only after `ms`; without it, never. */
  | { kind: "slow_connect"; ms?: number }
  /** The right answer, after `ms`. */
  | { kind: "slow_answer"; ms: number }
  /** The status and half of the answer at once; the rest never. */
  | { kind: "half_answer" }
  /** The connection is cut: before the answer, or in the middle of its body. */
  | { kind: "reset"; during?: "answer" }
  /** A status, with a body that no log may show. */
  | { kind: "status"; status: number; retryAfter?: string }
  /** To `location`, or to another path of this server. */
  | { kind: "redirect"; status?: number; location?: string }
  | { kind: "not_json" }
  | { kind: "too_large" }
  | { kind: "extra_answer" }
  | { kind: "missing_answer" };

export interface Vendor {
  /** What the operator writes in CG_AI_TRIAGE_URL. */
  url: string;
  caPem: string;
  /** A directory with the authority's certificate in it, and the file's name. */
  caDir: string;
  caFile: string;
  requests: VendorRequest[];
  /** The texts of `requests`. */
  readonly texts: string[];
  /** The TCP connections it was opened, with a request or not. */
  readonly connections: number;
  /** The most requests it had at one time. */
  readonly mostAtOnce: number;
  /** The probability of each question; one that is left out says 0.1. `usage: null` leaves it out. */
  answer(
    of: (request: VendorRequest) => Record<string, number>,
    more?: { model?: string; usage?: { input_tokens: number; output_tokens: number } | null },
  ): void;
  /** Fail so from now on, or for the next `times` connections or requests. */
  fail(failure: VendorFailure, times?: number): void;
  heal(): void;
  close(): Promise<void>;
}

/** Words that a failing vendor says, and that no log or answer of the sender may repeat. */
export const VENDOR_WORDS = "words-of-the-vendor";

export async function startVendor(
  options: {
    certificateFor?: string;
    path?: string;
    /** Where it listens, for the bundle's tests, whose vendor is in a container (vendor-container.ts). */
    host?: string;
    port?: number;
  } = {},
): Promise<Vendor> {
  const pki = await testPki(options.certificateFor);
  const requests: VendorRequest[] = [];
  const sockets = new Set<Socket>();
  const timers = new Set<NodeJS.Timeout>();
  let failure: VendorFailure | null = null;
  let left = 0;
  let connections = 0;
  let now = 0;
  let most = 0;
  let answers: (request: VendorRequest) => Record<string, number> = () => ({});
  let model: string | undefined;
  let usage: { input_tokens: number; output_tokens: number } | null = {
    input_tokens: 700,
    output_tokens: 9,
  };

  const take = (): VendorFailure | null => {
    const mine = failure;
    if (mine !== null && --left <= 0) failure = null;
    return mine;
  };
  const later = (ms: number, act: () => void): void => {
    const timer = setTimeout(() => {
      timers.delete(timer);
      act();
    }, ms);
    timers.add(timer);
  };

  const goodAnswer = (request: VendorRequest) => {
    const said = answers(request);
    return {
      model: model ?? request.model,
      answers: Object.fromEntries(
        request.asked.map((id) => [id, { type: "noul", noul: said[id] ?? 0.1 }]),
      ) as Record<string, unknown>,
      ...(usage === null ? {} : { usage }),
    };
  };

  const respond = (request: VendorRequest, res: ServerResponse): void => {
    const json = (status: number, body: unknown, headers: Record<string, string> = {}) =>
      res
        .writeHead(status, { "content-type": "application/json", ...headers })
        .end(typeof body === "string" ? body : JSON.stringify(body));
    const mine = failure?.kind === "slow_connect" ? null : take();
    switch (mine?.kind) {
      case undefined:
      case "slow_connect":
        return void json(200, goodAnswer(request));
      case "silent":
        return;
      case "slow_answer":
        return void later(mine.ms, () => json(200, goodAnswer(request)));
      case "half_answer":
        res.writeHead(200, { "content-type": "application/json" });
        return void res.write('{"model":');
      case "reset":
        if (mine.during === undefined) return void res.socket?.destroy();
        res.writeHead(200, { "content-type": "application/json", "content-length": "500" });
        res.write('{"model":');
        return void later(20, () => res.socket?.destroy());
      case "status":
        return void json(
          mine.status,
          { error: `${VENDOR_WORDS} ${request.text}` },
          mine.retryAfter === undefined ? {} : { "retry-after": mine.retryAfter },
        );
      case "redirect":
        return void json(mine.status ?? 307, VENDOR_WORDS, {
          location: mine.location ?? "/elsewhere",
        });
      case "not_json":
        return void json(200, `<html>${VENDOR_WORDS}</html>`);
      case "too_large":
        return void json(200, { ...goodAnswer(request), padding: "x".repeat(128 * 1024) });
      case "extra_answer": {
        const good = goodAnswer(request);
        good.answers.not_asked = { type: "noul", noul: 0.5 };
        return void json(200, good);
      }
      case "missing_answer": {
        const good = goodAnswer(request);
        delete good.answers[request.asked[0] ?? ""];
        return void json(200, good);
      }
    }
  };

  const https = createHttpsServer({ key: pki.key, cert: pki.cert }, (req, res) => {
    now += 1;
    most = Math.max(most, now);
    res.on("close", () => {
      now -= 1;
    });
    res.on("error", () => {});
    const parts: Buffer[] = [];
    req.on("error", () => {});
    req.on("data", (part: Buffer) => parts.push(part));
    req.on("end", () => {
      const request = asRequest(req, Buffer.concat(parts).toString("utf8"));
      requests.push(request);
      respond(request, res);
    });
  });
  https.on("tlsClientError", () => {});

  // The connection is taken here and handed to TLS, at once or later.
  const front = createServer((socket) => {
    connections += 1;
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    socket.on("error", () => {});
    if (failure?.kind !== "slow_connect") return void https.emit("connection", socket);
    const { ms } = failure;
    take();
    if (ms !== undefined) later(ms, () => https.emit("connection", socket));
  });
  front.listen({ host: options.host ?? "127.0.0.1", port: options.port ?? 0 });
  await once(front, "listening");

  const caDir = mkdtempSync(join(tmpdir(), "cg-ai-vendor-"));
  writeFileSync(join(caDir, "vendor-ca.pem"), pki.caPem);

  return {
    url: `https://127.0.0.1:${(front.address() as AddressInfo).port}${options.path ?? "/v1/decide"}`,
    caPem: pki.caPem,
    caDir,
    caFile: "vendor-ca.pem",
    requests,
    get texts() {
      return requests.map((request) => request.text);
    },
    get connections() {
      return connections;
    },
    get mostAtOnce() {
      return most;
    },
    answer(of, more = {}) {
      answers = of;
      model = more.model;
      if (more.usage !== undefined) usage = more.usage;
    },
    fail(next, times = Number.POSITIVE_INFINITY) {
      failure = next;
      left = times;
    },
    heal() {
      failure = null;
    },
    async close() {
      for (const timer of timers) clearTimeout(timer);
      const closed = once(front, "close");
      front.close();
      for (const socket of sockets) socket.destroy();
      await closed;
      rmSync(caDir, { recursive: true, force: true });
    },
  };
}

function asRequest(req: IncomingMessage, body: string): VendorRequest {
  const headers: [string, string][] = [];
  for (let i = 0; i < req.rawHeaders.length; i += 2) {
    headers.push([req.rawHeaders[i] ?? "", req.rawHeaders[i + 1] ?? ""]);
  }
  let said: { model?: unknown; state?: unknown; questions?: unknown } = {};
  try {
    said = JSON.parse(body) as typeof said;
  } catch {
    // Recorded as it came, with nothing read of it.
  }
  return {
    at: performance.now(),
    method: req.method ?? "",
    path: req.url ?? "",
    headers,
    body,
    model: typeof said.model === "string" ? said.model : "",
    text: typeof said.state === "string" ? said.state : "",
    asked: typeof said.questions === "object" ? Object.keys(said.questions ?? {}) : [],
  };
}
