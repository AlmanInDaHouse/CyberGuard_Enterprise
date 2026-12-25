import { createRequire } from "node:module";
import type { CommandKey } from "./key.js";

// SPEC-037 §Data contracts §1 — the command: what an order says to its agent, signed over its JCS
// form (RFC 8785) by the command key. The agent verifies that form of the object it receives, so
// what is stored, sent and signed is one object. `canonicalize` is CJS (`forensic/canonical.ts`).
const canonicalize = createRequire(import.meta.url)("canonicalize") as (
  value: unknown,
) => string | undefined;

export type Action = "isolate" | "release" | "kill";

/** The process a kill ends, by the three values of its Launch. */
export interface KillParams {
  pid: number;
  /** The kernel's creation time in Unix nanoseconds, decimal: a string, since a JSON number does
   *  not hold it. */
  created_time: string;
  image_path: string;
}

/** What an order decides of its command; the rest is the signer's. */
export interface Order {
  /** A UUIDv7, in lowercase. */
  command_id: string;
  org_id: string;
  agent_id: string;
  sequence: number;
  action: Action;
  /** `{}` for `isolate` and `release`. */
  params: KillParams | Record<string, never>;
  /** `YYYY-MM-DDTHH:MM:SS.sssZ`, by the api's clock. */
  issued_at: string;
  expires_at: string;
}

/** §Data contracts §1's object, its eleven members. */
export interface Command extends Order {
  command_version: "1";
  key_id: string;
  /** Ed25519, unpadded base64url. */
  signature: string;
}

/** The largest command, its JSON in UTF-8 (§Data contracts §1). */
export const MAX_COMMAND_BYTES = 40 * 1024;

/** A command's size as ingest measures it before it sends it. */
export function commandBytes(command: Command): number {
  return Buffer.byteLength(JSON.stringify(command), "utf8");
}

/**
 * The command of `order`, signed by `key`. Its members are taken one by one, so that nothing else
 * the caller's object holds reaches an agent.
 */
export async function signCommand(key: CommandKey, order: Order): Promise<Command> {
  const unsigned = {
    command_version: "1",
    command_id: order.command_id,
    org_id: order.org_id,
    agent_id: order.agent_id,
    sequence: order.sequence,
    action: order.action,
    params: order.params,
    issued_at: order.issued_at,
    expires_at: order.expires_at,
    key_id: key.id,
  } as const;
  const canonical = canonicalize(unsigned);
  if (canonical === undefined) throw new Error("command: the order did not canonicalize");
  const signature = await key.sign(new TextEncoder().encode(canonical));
  return { ...unsigned, signature: Buffer.from(signature).toString("base64url") };
}
