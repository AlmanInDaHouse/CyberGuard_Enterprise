/**
 * The reader's side of `ai-link` (SPEC-039 §Data contracts §6): two calls to the sender, and nothing
 * else of the network.
 */
import {
  type RateReply,
  type RateRequest,
  type SenderConfig,
  rateReplySchema,
  senderConfigSchema,
} from "../link/index.js";

export interface SenderLink {
  config(): Promise<SenderConfig>;
  rate(request: RateRequest): Promise<RateReply>;
}

/** The sender did not answer, or not in the form of `link/index.ts`. */
export class SenderSilentError extends Error {
  constructor(
    readonly code: string,
    /** Whether the request may have reached it: a text that may have gone on to the vendor. */
    readonly left: boolean,
  ) {
    super(`the sender did not answer (${code})`);
    this.name = "SenderSilentError";
  }
}

interface Cause {
  code?: unknown;
  syscall?: unknown;
}
/** No connection was made: the name was not found, or nobody took it at any of its addresses. A
 *  connection that was made and then lost says so of another call, and its request may have left. */
function neverConnected(cause: unknown): boolean {
  const tries: Cause[] = cause instanceof AggregateError ? cause.errors : [cause as Cause];
  return (
    tries.length > 0 &&
    tries.every(
      (t) =>
        t?.syscall === "connect" ||
        t?.syscall === "getaddrinfo" ||
        t?.code === "UND_ERR_CONNECT_TIMEOUT",
    )
  );
}

const CONFIG_TIMEOUT_MS = 4_000;
/** The sender's own time for the vendor is 20 seconds (§Operational §3). */
const RATE_TIMEOUT_MS = 30_000;
/** Statuses that say the sender did not take the request itself: its form or its size. */
const NOT_TAKEN = new Set([400, 413, 415, 422]);

/** `fetch` in Node 22 follows no proxy of the environment. */
export function httpSender(
  url: string,
  timeouts: { configMs?: number; rateMs?: number } = {},
): SenderLink {
  const call = async (path: string, ms: number, init: RequestInit = {}): Promise<Response> => {
    try {
      return await fetch(new URL(path, url), {
        ...init,
        redirect: "error",
        signal: AbortSignal.timeout(ms),
      });
    } catch (err) {
      const e = err as { name?: string; cause?: Cause };
      throw new SenderSilentError(
        String(e.cause?.code ?? e.name ?? "unknown"),
        !neverConnected(e.cause),
      );
    }
  };
  const json = async (response: Response): Promise<unknown> => {
    try {
      return await response.json();
    } catch {
      throw new SenderSilentError("body", true);
    }
  };
  return {
    async config() {
      const response = await call("/config", timeouts.configMs ?? CONFIG_TIMEOUT_MS);
      const parsed = senderConfigSchema.safeParse(await json(response));
      if (!response.ok || !parsed.success) {
        throw new SenderSilentError(`status_${response.status}`, true);
      }
      return parsed.data;
    },
    async rate(request) {
      const response = await call("/rate", timeouts.rateMs ?? RATE_TIMEOUT_MS, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(request),
      });
      if (NOT_TAKEN.has(response.status)) {
        await response.body?.cancel();
        return { word: "refused", wait_seconds: null };
      }
      const parsed = rateReplySchema.safeParse(await json(response));
      if (!response.ok || !parsed.success) {
        throw new SenderSilentError(`status_${response.status}`, true);
      }
      return parsed.data;
    },
  };
}
