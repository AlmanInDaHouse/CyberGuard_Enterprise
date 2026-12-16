import dns from "node:dns";
import type { IncomingHttpHeaders } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import { type AddressInfo, type Server, type Socket, createServer } from "node:net";
import type { Config } from "../../src/config.js";
import type { NotifyConfig } from "../../src/notify/index.js";
import { buildNotifyConfig } from "../../src/notify/transport.js";
import { type LoopbackCert, loopbackCert } from "./tls-cert.js";

// SPEC-014 Amendment 2026-12-15 — the webhook suites' receivers (notify_ac_005 to
// notify_ac_010, soar_ac_008 and soar_ac_009): a local HTTPS listener that records each
// request and answers as its options say, a listener that never answers the TLS
// handshake, and a closed port. Nothing leaves the host: the send is given the
// listener's certificate as its trusted root, as only the tests do.

export interface ReceivedPost {
  method: string;
  /** The request's target: the URL's path and query. */
  target: string;
  headers: IncomingHttpHeaders;
  /** The names of the headers received, lower-cased, in their order. */
  headerNames: string[];
  body: string;
  /** Date.now() when the body ended. */
  at: number;
}

export interface ListenerOptions {
  /** The certificate it serves: the loopback one by default, the tests' trusted root. */
  cert?: LoopbackCert;
  /** The status it answers (200 by default). */
  status?: number;
  /** Headers of its answer, such as a Location. */
  headers?: Record<string, string>;
  /** Accept each request and never answer it. */
  hang?: boolean;
}

export interface WebhookListener {
  port: number;
  posts: ReceivedPost[];
  /** The TCP connections it accepted. */
  connections(): number;
  /** An https URL to it: `host` (127.0.0.1 by default) on its port, then `target`. */
  url(target?: string, host?: string): string;
  /** The bodies it received, parsed as JSON. */
  bodies(): Record<string, unknown>[];
  close(): Promise<void>;
}

/** An HTTPS listener on 127.0.0.1 that records the requests it receives. */
export async function webhookListener(opts: ListenerOptions = {}): Promise<WebhookListener> {
  const cert = opts.cert ?? (await loopbackCert());
  const posts: ReceivedPost[] = [];
  const sockets = new Set<Socket>();
  let accepted = 0;
  const server = createHttpsServer({ key: cert.key, cert: cert.cert }, (req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      const raw = req.rawHeaders;
      posts.push({
        method: req.method ?? "",
        target: req.url ?? "",
        headers: req.headers,
        headerNames: raw.filter((_, i) => i % 2 === 0).map((name) => name.toLowerCase()),
        body: Buffer.concat(chunks).toString("utf8"),
        at: Date.now(),
      });
      if (opts.hang) return;
      res.writeHead(opts.status ?? 200, opts.headers ?? {});
      res.end("ok");
    });
  });
  server.on("connection", (socket: Socket) => {
    accepted += 1;
    sockets.add(socket);
    socket.once("close", () => sockets.delete(socket));
  });
  // A client that refuses the certificate ends the handshake; that is the test's case.
  server.on("tlsClientError", () => {});
  await listen(server);
  const port = (server.address() as AddressInfo).port;
  return {
    port,
    posts,
    connections: () => accepted,
    url: (target = "/hook", host = "127.0.0.1") => `https://${host}:${port}${target}`,
    bodies: () => posts.map((p) => JSON.parse(p.body) as Record<string, unknown>),
    close: () => closeServer(server, sockets),
  };
}

/** A TCP listener that accepts each connection and never answers: no TLS handshake. */
export async function silentListener(): Promise<{ port: number; close(): Promise<void> }> {
  const sockets = new Set<Socket>();
  const server = createServer((socket) => {
    sockets.add(socket);
    socket.on("error", () => {});
    socket.once("close", () => sockets.delete(socket));
  });
  await listen(server);
  return {
    port: (server.address() as AddressInfo).port,
    close: () => closeServer(server, sockets),
  };
}

/** A port on 127.0.0.1 that nothing listens on: bound, then closed. */
export async function closedPort(): Promise<number> {
  const server = createServer();
  await listen(server);
  const port = (server.address() as AddressInfo).port;
  await closeServer(server, new Set());
  return port;
}

function listen(server: Server): Promise<void> {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen({ host: "127.0.0.1", port: 0 }, () => resolve());
  });
}

function closeServer(server: Server, sockets: Set<Socket>): Promise<void> {
  for (const socket of sockets) socket.destroy();
  return new Promise((resolve) => server.close(() => resolve()));
}

type LookupCallback = (
  err: NodeJS.ErrnoException | null,
  address: string | dns.LookupAddress[],
  family?: number,
) => void;

/**
 * Resolve every name under `domain` to 127.0.0.1 in this process, as a hosts entry
 * would, so that a URL's host can hold a marker and still reach a local listener.
 * Node's connection looks a name up through `dns.lookup`, which this replaces until the
 * returned function restores it.
 */
export function resolveToLoopback(domain: string): () => void {
  const original = dns.lookup;
  const patched = (
    host: string,
    options: dns.LookupOptions | number | LookupCallback,
    callback?: LookupCallback,
  ): void => {
    const cb = (typeof options === "function" ? options : callback) as LookupCallback;
    const opts = typeof options === "object" ? options : {};
    if (!host.endsWith(`.${domain}`)) {
      (original as (...args: unknown[]) => void)(host, options, callback);
      return;
    }
    if (opts.all) cb(null, [{ address: "127.0.0.1", family: 4 }]);
    else cb(null, "127.0.0.1", 4);
  };
  (dns as { lookup: unknown }).lookup = patched;
  return () => {
    (dns as { lookup: unknown }).lookup = original;
  };
}

export interface CarrierLogLine {
  obj: Record<string, unknown>;
  msg: string;
  /** Date.now() when the line was written. */
  at: number;
}

export interface CarrierOptions {
  /** The trusted roots the send is given (the loopback certificate's by default). */
  ca?: string;
  /** The spy mailer's email part, beside the webhook. */
  email?: NotifyConfig["email"];
  /** The carrier's send limit, shortened. */
  sendLimitMs?: number;
  /** Other variables of the configuration, such as the webhook's format. */
  extra?: Partial<Config>;
}

/**
 * SPEC-014's carrier as ingest builds it, from `config` with INGEST_NOTIFY_WEBHOOK_URL
 * set to `url` and no SMTP block, its log captured.
 */
export async function webhookCarrier(
  config: Config,
  url: string,
  opts: CarrierOptions = {},
): Promise<{ notify: NotifyConfig; logs: CarrierLogLine[] }> {
  const ca = opts.ca ?? (await loopbackCert()).cert;
  const built = buildNotifyConfig(
    {
      ...config,
      INGEST_SMTP_HOST: undefined,
      INGEST_SMTP_PORT: undefined,
      INGEST_SMTP_USER: undefined,
      INGEST_SMTP_PASS: undefined,
      INGEST_SMTP_FROM: undefined,
      INGEST_NOTIFY_RECIPIENT: undefined,
      INGEST_NOTIFY_WEBHOOK_URL: url,
      ...opts.extra,
    },
    { tls: { ca } },
  );
  if (!built) throw new Error("notification not built");
  const logs: CarrierLogLine[] = [];
  const notify: NotifyConfig = {
    ...built,
    ...(opts.email ? { email: opts.email } : {}),
    ...(opts.sendLimitMs !== undefined ? { sendLimitMs: opts.sendLimitMs } : {}),
    log: { warn: (obj, msg) => logs.push({ obj, msg, at: Date.now() }) },
  };
  return { notify, logs };
}
