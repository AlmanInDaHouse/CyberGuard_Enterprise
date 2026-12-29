import type { ClientRequest, IncomingMessage } from "node:http";
import { type RequestOptions, request } from "node:https";
import { type ConnectionOptions, createSecureContext, rootCertificates } from "node:tls";
import type { RateWord } from "../link/index.js";
import { MAX_ANSWER_BYTES, messageHeaders } from "../message/index.js";

/**
 * One text to the configured address (SPEC-039 §Operational §3): one POST with Node's own client on
 * a connection of its own. It follows no redirect, uses no proxy, repeats nothing, and says what
 * failed in one word (§Operational §5). A vendor's words and Node's errors, which can quote them,
 * end here.
 */

/** To connect: the name, TCP and TLS together. */
export const CONNECT_MS = 5_000;
/** In all, the answer's body included. */
export const TOTAL_MS = 20_000;
/** The most that a `Retry-After` makes the reader wait (§Operational §5). */
export const MAX_WAIT_SECONDS = 300;

export type VendorOutcome =
  | { status: 200; body: Buffer }
  | { word: RateWord; wait_seconds: number | null };

export interface VendorOptions {
  address: string;
  key: string;
  /** The certificates of the CA file, trusted alone; `null` for the public authorities. */
  ca: string[] | null;
  /** The public authorities: the ones that Node carries, but in a test. */
  publicRoots?: readonly string[];
  connectMs?: number;
  totalMs?: number;
  /** Hears the status of each answer, and nothing else of it: the evaluation's tool says it (SPEC-039
   *  Amendment 2026-12-29). The sender gives none. */
  said?: (status: number) => void;
}

export interface VendorClient {
  /** `signal` ends the text at once, as `unavailable`: the sender stops. */
  post(body: string, signal: AbortSignal): Promise<VendorOutcome>;
}

export function createVendorClient(options: VendorOptions): VendorClient {
  const url = new URL(options.address);
  const { connectMs = CONNECT_MS, totalMs = TOTAL_MS } = options;
  // Named here, the authorities are these and none that the environment adds.
  const secureContext = createSecureContext({
    ca: options.ca ?? [...(options.publicRoots ?? rootCertificates)],
  });

  const open = (body: string): ClientRequest => {
    const how: RequestOptions & ConnectionOptions = {
      // An IPv6 host has brackets in an address, and none to connect.
      hostname: url.hostname.replace(/^\[(.*)\]$/, "$1"),
      port: url.port === "" ? 443 : Number(url.port),
      path: url.pathname,
      method: "POST",
      // No agent: nothing is kept or shared, and no proxy of the environment is read.
      agent: false,
      secureContext,
      rejectUnauthorized: true,
      headers: messageHeaders(url, options.key, body),
    };
    const req = request(how);
    // Node's own, which is not among the headers of SPEC-038 §Data contracts §6.
    req.removeHeader("Connection");
    return req;
  };

  return {
    post: (body, signal) =>
      new Promise((resolve) => {
        const unavailable = () => finish({ word: "unavailable", wait_seconds: null });
        const req = open(body);
        const connecting = setTimeout(unavailable, connectMs);
        const whole = setTimeout(unavailable, totalMs);
        let settled = false;
        // Destroying the request ends its connection, so none outlives its text.
        const finish = (outcome: VendorOutcome): void => {
          if (settled) return;
          settled = true;
          clearTimeout(connecting);
          clearTimeout(whole);
          signal.removeEventListener("abort", unavailable);
          req.destroy();
          resolve(outcome);
        };
        signal.addEventListener("abort", unavailable);
        req.once("socket", (socket) =>
          socket.once("secureConnect", () => clearTimeout(connecting)),
        );
        // No connection, a certificate not trusted, a connection cut, an answer that is not HTTP.
        req.on("error", unavailable);
        req.on("close", unavailable);
        req.once("response", (res) => {
          options.said?.(res.statusCode ?? 0);
          readResponse(res, finish, unavailable);
        });
        if (signal.aborted) return unavailable();
        req.end(body, "utf8");
      }),
  };
}

function readResponse(
  res: IncomingMessage,
  finish: (outcome: VendorOutcome) => void,
  unavailable: () => void,
): void {
  res.on("error", unavailable);
  const status = res.statusCode ?? 0;
  if (status !== 200) {
    // Only the status is read: the body, which can hold the vendor's words, is not.
    finish({ word: wordOf(status), wait_seconds: waitSeconds(res.headers["retry-after"]) });
    return;
  }
  const parts: Buffer[] = [];
  let size = 0;
  res.on("data", (part: Buffer) => {
    size += part.length;
    if (size > MAX_ANSWER_BYTES) finish({ word: "bad_answer", wait_seconds: null });
    else parts.push(part);
  });
  res.on("end", () => finish({ status: 200, body: Buffer.concat(parts) }));
}

/** §Operational §5's groups. */
function wordOf(status: number): RateWord {
  if (status === 401 || status === 402 || status === 403) return "key";
  if (status === 404 || (status >= 300 && status < 400)) return "not_found";
  if (status === 400 || status === 413 || status === 422) return "vendor_refused";
  // A success that is not 200 is an answer that SPEC-038 §Data contracts §7 refuses.
  if (status >= 200 && status < 300) return "bad_answer";
  return "unavailable";
}

const HTTP_DATE =
  /^(Mon|Tue|Wed|Thu|Fri|Sat|Sun), \d{2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}:\d{2} GMT$/;

/** `Retry-After`, a number of seconds or a date, up to `MAX_WAIT_SECONDS`; else `null`. */
function waitSeconds(value: string | undefined): number | null {
  if (value === undefined) return null;
  let seconds: number;
  if (/^\d+$/.test(value)) seconds = Number(value);
  else if (HTTP_DATE.test(value)) seconds = Math.ceil((Date.parse(value) - Date.now()) / 1000);
  else return null;
  if (Number.isNaN(seconds)) return null;
  return Math.min(Math.max(seconds, 0), MAX_WAIT_SECONDS);
}
