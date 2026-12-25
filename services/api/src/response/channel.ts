// SPEC-037 §Data contracts §7 — whether an agent takes this api's orders, as the agent last said
// of its response channel in `ingest.agents` (§Data contracts §4). An agent's item answers it, and
// an order reads it again in its own transaction.

/** `ready`; `no_channel`, it never sent its state; `no_key`, it pinned none; `other_key`, it
 *  pinned another than the api's. */
export type ChannelStatus = "ready" | "no_channel" | "no_key" | "other_key";

/** What of an agent's row says it. */
export interface ChannelColumns {
  command_key_id: string | null;
  command_state_at: Date | null;
}

/** The status of an agent for the api whose command key's id is `keyId`. */
export function channelStatus(agent: ChannelColumns, keyId: string): ChannelStatus {
  if (agent.command_state_at === null) return "no_channel";
  if (agent.command_key_id === null) return "no_key";
  return agent.command_key_id === keyId ? "ready" : "other_key";
}
