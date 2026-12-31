import type { Generated } from "kysely";

/** Kysely database interface for the SPEC-004 Postgres schema. */
export interface Database {
  ca: CaTable;
  agents: AgentsTable;
  enrollment_tokens: EnrollmentTokensTable;
}

export interface CaTable {
  id: Generated<number>;
  cert_pem: string;
  private_key: Buffer;
  created_at: Generated<Date>;
}

export interface AgentsTable {
  agent_id: string;
  org_id: Generated<string>;
  pubkey: Buffer;
  cert_pem: string;
  enrolled_at: Generated<Date>;
  expires_at: Date;
  last_seen: Date | null;
  /** SPEC-025 §Data contracts §1. */
  enrolled_by_token_id: string | null;
  hostname: string | null;
  platform: string | null;
  agent_version: string | null;
  revoked_at: Date | null;
  revocation_reason: string | null;
  process_started_at: Date | null;
  previous_process_started_at: Date | null;
  duplicate_signal: "superseded_certificate" | "interleaved_process" | null;
  duplicate_signal_at: Date | null;
  pending_cert_pem: string | null;
  /** SPEC-037 §Data contracts §4: null until an agent with the response channel reports. The
   *  sequence is a bigint, which `pg` gives as text. */
  command_key_id: string | null;
  command_sequence: string | null;
  isolation: string | null;
  isolation_since: Date | null;
  command_state_at: Date | null;
  command_signature_refused_at: Date | null;
  /** SPEC-036 Amendment 2026-12-25 §3 to §5 (migration 0016). `last_seen` and every start of a
   *  silence are compared in SQL alone: a `Date` cuts their microseconds. */
  host_kind: "server" | "workstation" | null;
  leaving: "stop" | "shutdown" | "suspend" | null;
  always_on: boolean | null;
  last_silence_since: Date | null;
  last_silence_until: Date | null;
  last_silence_leaving: "stop" | "shutdown" | "suspend" | null;
  last_silence_ended: "windows_started" | "agent_started" | "reached_again" | "unknown" | null;
  last_silence_taken: boolean | null;
  summary_silent_since: Date | null;
  summary_announced_since: Date | null;
  summary_unheard_since: Date | null;
  /** SPEC-042 §Data contracts §1 (migration 0019): written at the enrollment alone. */
  enrolled_platform: Generated<"windows" | "linux" | "other">;
}

export type TokenState = "issued" | "consumed" | "expired";

/** SPEC-025 §Data contracts §1: the token's SHA-256 alone, under its identifier. */
export interface EnrollmentTokensTable {
  token_id: string;
  token_sha256: Buffer;
  org_id: Generated<string>;
  scope: Generated<string>;
  state: Generated<TokenState>;
  issued_at: Generated<Date>;
  expires_at: Date;
  consumed_at: Date | null;
  max_uses: Generated<number>;
  uses: Generated<number>;
  withdrawn_at: Date | null;
}
