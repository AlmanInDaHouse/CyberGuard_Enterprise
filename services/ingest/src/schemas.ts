import { z } from "zod";

/** SPEC-002 enrollment request (SPEC-004 FR-003). */
export const EnrollRequestSchema = z.object({
  envelope_version: z.string().min(1),
  enrollment_token: z.string().min(1),
  // base64url-unpadded raw Ed25519 public key — must decode to 32 bytes.
  agent_pubkey: z.string().refine((v) => decodeB64url(v)?.length === 32, {
    message: "agent_pubkey must be a base64url-encoded 32-byte key",
  }),
  agent_hostname: z.string().min(1),
  agent_platform: z.string().min(1),
  agent_version: z.string().min(1),
});
export type EnrollRequest = z.infer<typeof EnrollRequestSchema>;

const AgentBlockSchema = z.object({
  agent_id: z.string().min(1),
  agent_version: z.string().min(1),
  agent_platform: z.string().min(1),
  agent_hostname: z.string().min(1),
});

/**
 * Unix nanoseconds UTC as 1 to 19 decimal digits without a leading 0, below 2^63, what
 * the `DateTime64(9)` columns hold (SPEC-017 Amendment 2026-10-16): `BigInt` alone would
 * read "0x10" and "". One refinement, so that `BigInt` only ever sees digits.
 */
const NanosSchema = z.string().refine((v) => /^[1-9][0-9]{0,18}$/.test(v) && BigInt(v) < 2n ** 63n);

/**
 * What the wire accepted before zod 4, kept: zod 4's `z.uuid()` admits only RFC 9562's
 * versions and variant and its `.int()` only safe integers, where zod 3's `.uuid()` took any
 * 8-4-4-4-12 hexadecimal string (zod 4's `z.guid()`) and its `.int()` any integer. Its IP
 * address patterns are zod 3.25.76's own, since zod 4's `z.ipv4()` and `z.ipv6()` refuse
 * the zone a link-local address may carry and take forms zod 3 refused. The two patterns are
 * copied from zod 3.25.76 (src/v3/types.ts, https://github.com/colinhacks/zod), Copyright (c)
 * 2025 Colin McDonnell, MIT License, whose condition reads: "The above copyright notice and
 * this permission notice shall be included in all copies or substantial portions of the
 * Software." NOTICE carries the attribution.
 */
const UuidSchema = z.guid();
const NonNegativeIntegerSchema = z.number().refine(Number.isInteger).nonnegative();
const IPV4 =
  /^(?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9][0-9]|[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9][0-9]|[0-9])$/;
const IPV6 =
  /^(([0-9a-fA-F]{1,4}:){7,7}[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,7}:|([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,5}(:[0-9a-fA-F]{1,4}){1,2}|([0-9a-fA-F]{1,4}:){1,4}(:[0-9a-fA-F]{1,4}){1,3}|([0-9a-fA-F]{1,4}:){1,3}(:[0-9a-fA-F]{1,4}){1,4}|([0-9a-fA-F]{1,4}:){1,2}(:[0-9a-fA-F]{1,4}){1,5}|[0-9a-fA-F]{1,4}:((:[0-9a-fA-F]{1,4}){1,6})|:((:[0-9a-fA-F]{1,4}){1,7}|:)|fe80:(:[0-9a-fA-F]{0,4}){0,4}%[0-9a-zA-Z]{1,}|::(ffff(:0{1,4}){0,1}:){0,1}((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])|([0-9a-fA-F]{1,4}:){1,4}:((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9]))$/;
/** An IP address in text, as zod 3's `.ip()` read one. */
export const IpTextSchema = z.string().refine((v) => IPV4.test(v) || IPV6.test(v));

/** A pid that fits the `UInt32` columns (SPEC-017 Amendment 2026-10-16). */
const PidSchema = z.number().int().min(0).max(4_294_967_295);

/**
 * A process's command line, of at most 4096 UTF-16 code units, where an agent's has 3328 at most
 * (SPEC-021 §Data contracts §1, §2). Not zod's `.max()`, which counts code points.
 */
const CommandLineSchema = z.string().refine((v) => v.length <= 4096);

/** A Windows SID in string form, `S-1-` and decimal fields, of at most 256 characters. */
const SidSchema = z
  .string()
  .max(256)
  .regex(/^S-1-[0-9]+(?:-[0-9]+)*$/);

/** SPEC-005 CGES Process sub-object (event.process) per ADR-0011 + γ DDL. */
const CgesProcessSchema = z.object({
  pid: PidSchema,
  uid: z.string().min(1),
  name: z.string().min(1),
  /** Always present; null on AC-004 cache-miss; string-encoded nanos otherwise. */
  created_time: NanosSchema.nullable(),
  /** SPEC-037 §Data contracts §5: a Launch's, when its payload has one; absent otherwise. */
  cg_kernel_created_time: NanosSchema.optional(),
  /** Absent on AC-005 Launch path; integer on Terminate. */
  exit_code: z.number().int().min(-2_147_483_648).max(2_147_483_647).optional(),
  /** Null on AC-007 PPID unresolvable; integer otherwise. */
  parent_pid: PidSchema.nullable(),
  /** '' on a Terminate and on a Launch whose line is empty or unknown (SPEC-021). */
  command_line: CommandLineSchema,
  /** SPEC-021 §Data contracts §2: the user the process runs as; absent when it is unknown. */
  user: z.object({ uid: SidSchema }).optional(),
  /** SPEC-021's three markers, absent from an older agent's element, whose Launch then reads as
   *  unknown and not as empty. */
  cg_cmd_line_redacted: z.boolean().optional(),
  cg_cmd_line_possibly_truncated: z.boolean().optional(),
  cg_kernel_record_unavailable: z.boolean().optional(),
  /** An older agent's member, always '' from it: taken, and stored nowhere (ADR-0020 §3). */
  subject_user_sid: z.string().optional(),
  image_file_name: z.string(),
});

/** SPEC-005 CGES Process Activity event shape (envelope.events[] element). */
const CgesProcessActivitySchema = z.object({
  event_id: UuidSchema,
  /** Strict literal per OCSF Process Activity + ADR-0006 + ADR-0011. */
  class_uid: z.literal(1007),
  /** Launch=1, Terminate=2 per ADR-0011 §3 CGES wire allow-list. */
  activity_id: z.union([z.literal(1), z.literal(2)]),
  process: CgesProcessSchema,
  /** String-encoded Unix nanoseconds UTC; avoids IEEE 754 precision loss. */
  time: NanosSchema,
});

/** SPEC-019 network endpoint: a valid IP address in text and a TCP port. */
const NetworkEndpointSchema = z.object({
  ip: IpTextSchema,
  port: z.number().int().min(0).max(65535),
});

/**
 * SPEC-019 CGES Network Activity event shape (envelope.events[] element): a TCP
 * connection opened (ADR-0018 §2–§6). `src_endpoint` is the initiator and
 * `dst_endpoint` the acceptor (ADR-0018 §4); `actor.process.uid` is present only
 * when the agent knew the process's creation time.
 */
const CgesNetworkActivitySchema = z.object({
  /** A UUID: the agent generates version 7; the version is not checked (SPEC-019 §Operational §6). */
  event_id: UuidSchema,
  class_uid: z.literal(4001),
  /** Open, the only activity the agent emits (ADR-0018 §2). */
  activity_id: z.literal(1),
  /** String-encoded Unix nanoseconds UTC, as for class 1007 (ADR-0018 §6). */
  time: NanosSchema,
  src_endpoint: NetworkEndpointSchema,
  dst_endpoint: NetworkEndpointSchema,
  connection_info: z.object({
    protocol_name: z.literal("tcp"),
    direction: z.enum(["outbound", "inbound"]),
  }),
  actor: z.object({
    process: z.object({
      /** Fits the UInt32 `process_pid` column (SPEC-019 Amendment 2026-10-10). */
      pid: PidSchema,
      uid: z.string().min(1).optional(),
    }),
  }),
});

/** The members every Authentication (3002) element has (SPEC-020 §Data contracts). */
const CgesAuthenticationBase = {
  /** A UUID: the agent generates version 7; the version is not checked. */
  event_id: UuidSchema,
  class_uid: z.literal(3002),
  category_uid: z.literal(3),
  /** Logon, the only activity the agent emits (ADR-0019 §2). */
  activity_id: z.literal(1),
  /** String-encoded Unix nanoseconds UTC, as for classes 1007 and 4001 (ADR-0019 §4). */
  time: NanosSchema,
  /** `name` and `domain` are as Windows wrote them, `-`, or `<withheld>` (SPEC-020 §Operational §3). */
  user: z.object({
    uid: z.string().min(1),
    name: z.string().min(1),
    domain: z.string().min(1),
  }),
  logon_type_id: z.number().int().min(0).max(99),
  auth_protocol: z.string().min(1),
  auth_protocol_id: z.union([z.literal(0), z.literal(1), z.literal(2), z.literal(99)]),
  /** Present only when the event has an address; no port (ADR-0019 §4). */
  src_endpoint: z
    .object({
      ip: IpTextSchema,
      hostname: z.string().min(1).optional(),
    })
    .optional(),
  /** What tells a logon of Linux from these (SPEC-042 §Data contracts §4). */
  service: z.never().optional(),
};

/** A Windows status code as lowercase hexadecimal text (SPEC-020 §Data contracts). */
const StatusCodeSchema = z.string().regex(/^0x[0-9a-f]{1,8}$/);

/**
 * SPEC-020 Authentication, a logon that succeeded: no failure codes; the elevated
 * token when the source carried it. `z.never().optional()` refuses a member that is
 * present at all.
 */
const CgesLogonSuccessSchema = z.object({
  ...CgesAuthenticationBase,
  status_id: z.literal(1),
  status_code: z.never().optional(),
  status_detail: z.never().optional(),
  cg_elevated_token: z.boolean().optional(),
});

/** SPEC-020 Authentication, a logon that failed: both codes; no elevated token. */
const CgesLogonFailureSchema = z.object({
  ...CgesAuthenticationBase,
  status_id: z.literal(2),
  status_code: StatusCodeSchema,
  status_detail: StatusCodeSchema,
  cg_elevated_token: z.never().optional(),
});

/** An account's number on Linux: 0 to 4294967294, the last that is one, in decimal digits. */
const LinuxUidSchema = z
  .string()
  .regex(/^(?:0|[1-9][0-9]{0,9})$/)
  .refine((v) => Number(v) <= 4_294_967_294);

/** An account's name on Linux, `-` when it is not known, or `<withheld>`. */
const LinuxAccountSchema = z.string().min(1).max(256);

/** What every logon of Linux has, and the three members that are Windows' (SPEC-042 §Data contracts §4). */
const CgesLinuxLogonBase = {
  ...CgesAuthenticationBase,
  user: z.object({
    uid: z.union([LinuxUidSchema, z.literal("-")]),
    name: LinuxAccountSchema,
    domain: z.literal("-"),
  }),
  status_code: z.never().optional(),
  status_detail: z.never().optional(),
  cg_elevated_token: z.never().optional(),
};

/** A logon by SSH: its method as the server's program names it, and its address when there is one. */
const SshLogon = {
  ...CgesLinuxLogonBase,
  service: z.object({ name: z.literal("ssh") }),
  logon_type_id: z.literal(10),
  auth_protocol: z.string().regex(/^[a-z0-9/-]{1,64}$/),
  auth_protocol_id: z.literal(99),
  src_endpoint: z.object({ ip: IpTextSchema }).optional(),
  cg_target_user: z.never().optional(),
};

/** A use of sudo: the account it turns into, and no address. */
const SudoUse = {
  ...CgesLinuxLogonBase,
  service: z.object({ name: z.literal("sudo") }),
  logon_type_id: z.literal(99),
  auth_protocol: z.literal("-"),
  auth_protocol_id: z.literal(0),
  src_endpoint: z.never().optional(),
  cg_target_user: z.object({ name: LinuxAccountSchema }),
};

const LinuxAccepted = { status_id: z.literal(1), cg_logon_outcome: z.never().optional() };
const LinuxRefused = {
  status_id: z.literal(2),
  cg_logon_outcome: z.enum(["no_such_account", "wrong_credential", "not_allowed", "unknown"]),
};

/**
 * SPEC-042 §Data contracts §4 — a logon of Linux, by SSH or with sudo. The name of an account that
 * does not exist is withheld, or the request is refused: people type passwords there.
 */
const CgesLinuxLogonSchema = z
  .union([
    z.object({ ...SshLogon, ...LinuxAccepted }),
    z.object({ ...SshLogon, ...LinuxRefused }),
    z.object({ ...SudoUse, ...LinuxAccepted }),
    z.object({ ...SudoUse, ...LinuxRefused }),
  ])
  .refine((e) => e.cg_logon_outcome !== "no_such_account" || e.user.name === "<withheld>");

/**
 * An events[] element: one of three classes, told apart by class_uid (SPEC-019,
 * SPEC-020); an Authentication element is one of Windows' two shapes, told apart by
 * status_id, or a logon of Linux, told from them by `service` (SPEC-042). Any other class is
 * invalid.
 */
const CgesEventSchema = z.union([
  CgesProcessActivitySchema,
  CgesNetworkActivitySchema,
  CgesLogonSuccessSchema,
  CgesLogonFailureSchema,
  CgesLinuxLogonSchema,
]);
export type CgesEvent = z.infer<typeof CgesEventSchema>;

/** The earliest and the latest inner `sent_at`, the range of the `DateTime64(3)` column. */
const SENT_AT_MIN_MS = Date.parse("1900-01-01T00:00:00.000Z");
const SENT_AT_MAX_MS = Date.parse("2299-12-31T23:59:59.999Z");

/**
 * The inner `sent_at` (SPEC-017 Amendment 2026-12-08, item 1.1): exactly the form the agent
 * writes, `YYYY-MM-DDTHH:MM:SS.sssZ`, naming a real time, which `toISOString` writes back the
 * same (a 30 February or an hour 24 does not), from 1900 to 2299.
 */
const SentAtSchema = z.string().refine((v) => {
  if (!/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}[.][0-9]{3}Z$/.test(v)) {
    return false;
  }
  const ms = Date.parse(v);
  return ms >= SENT_AT_MIN_MS && ms <= SENT_AT_MAX_MS && new Date(ms).toISOString() === v;
});

/** An integer the server reads exactly from JSON (SPEC-017 Amendment 2026-12-08, item 1.2). */
const SafeNonNegativeIntegerSchema = NonNegativeIntegerSchema.refine(
  (v) => v <= Number.MAX_SAFE_INTEGER,
);

/** A UUID in the canonical lowercase form a command's id has (SPEC-037 §Data contracts §1). */
const CanonicalUuidSchema = z
  .string()
  .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);

/** SPEC-037 §Data contracts §2 — `command_state`: what the agent says of its response channel. */
export const CommandStateSchema = z.object({
  /** The pinned command key's id; null with no pin. */
  key_id: z
    .string()
    .regex(/^sha256:[0-9a-f]{64}$/)
    .nullable(),
  last_sequence: SafeNonNegativeIntegerSchema,
  isolation: z.enum(["none", "isolated", "partial", "released_locally", "undone", "unknown"]),
  /** By the agent's clock; null when it does not say since when. */
  isolation_since: SentAtSchema.nullable(),
});
export type CommandState = z.infer<typeof CommandStateSchema>;

/**
 * SPEC-037 §Data contracts §2 — an element of `command_results`: how one order ended, in the
 * words the checks of `response_orders` hold (migration 0015_response_channel), so that Postgres
 * refuses none this schema takes.
 */
export const CommandResultSchema = z.object({
  command_id: CanonicalUuidSchema,
  outcome: z.enum([
    "done",
    "already",
    "not_found",
    "protected",
    "denied",
    "failed",
    "interrupted",
    "refused",
  ]),
  detail: z
    .enum([
      "no_address",
      "filtering_platform",
      "server_unreachable",
      "still_ending",
      "state_not_written",
      "not_installed",
      "windows_error",
    ])
    .nullable(),
  step: z.enum(["signature", "agent", "time", "replay", "form"]).nullable(),
  /** By the agent's clock. */
  at: SentAtSchema,
});
export type CommandResult = z.infer<typeof CommandResultSchema>;

/**
 * SPEC-036 Amendment 2026-12-25 §1 — `host_state`: what kind of computer it is, how long Windows
 * and the agent's process have been running, in whole seconds of Windows' tick count, and why the
 * agent leaves, absent while it goes on.
 */
export const HostStateSchema = z.object({
  kind: z.enum(["server", "workstation"]),
  windows_seconds: SafeNonNegativeIntegerSchema,
  agent_seconds: SafeNonNegativeIntegerSchema,
  leaving: z.enum(["stop", "shutdown", "suspend"]).optional(),
});
export type HostState = z.infer<typeof HostStateSchema>;

/**
 * The inner envelope. Its `uptime_seconds` may not put its process's start before 1900, the
 * earliest `sent_at` (SPEC-017 Amendment 2026-12-08, item 1.3).
 */
const InnerEnvelopeSchema = z
  .object({
    envelope_version: z.string().min(1),
    agent: AgentBlockSchema,
    sequence_number: SafeNonNegativeIntegerSchema,
    sent_at: SentAtSchema,
    status: z.enum(["online", "going_offline"]),
    uptime_seconds: NonNegativeIntegerSchema,
    /**
     * SPEC-005 events extension. Optional + default([]) for backward
     * compat with SPEC-001/002/003 envelopes that do not carry events
     * per SPEC-001 amendment 2026-05-23 narrowing-not-overriding semantics.
     * Each element is Process Activity, Network Activity (SPEC-019) or
     * Authentication (SPEC-020).
     */
    events: z.array(CgesEventSchema).optional().default([]),
    /**
     * SPEC-037 §Data contracts §2, absent from an older agent's body. Taken here as they come:
     * the channel reads them once the agent is authenticated (`response/channel.ts`), and drops
     * what is not of its form, so that neither refuses the request and its events.
     */
    command_state: z.unknown().optional(),
    command_results: z.unknown().optional(),
    /** SPEC-036 Amendment 2026-12-25 §1, absent from an older agent's body and from one not on
     *  Windows. Taken as it comes: one of another form is logged and taken as absent. */
    host_state: z.unknown().optional(),
  })
  .refine((b) => b.uptime_seconds * 1000 <= Date.parse(b.sent_at) - SENT_AT_MIN_MS);

/**
 * Whether every string value in `value` is well-formed UTF-16, with no lone surrogate (SPEC-017
 * Amendment 2026-12-08, item 1.4), which ClickHouse refuses. Iterative, so that the depth of a
 * request is no concern.
 */
export function wellFormedStrings(value: unknown): boolean {
  const pending: unknown[] = [value];
  while (pending.length > 0) {
    const v = pending.pop();
    if (typeof v === "string") {
      if (!wellFormed(v)) {
        return false;
      }
    } else if (v !== null && typeof v === "object") {
      for (const member of Object.values(v)) {
        pending.push(member);
      }
    }
  }
  return true;
}

function wellFormed(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    const unit = text.charCodeAt(i);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = text.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        return false;
      }
      i++;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      return false;
    }
  }
  return true;
}

/** SPEC-003 outer signed envelope (SPEC-004 FR-009). */
export const OuterEnvelopeSchema = z.object({
  outer_envelope_version: z.string().min(1),
  agent_id: z.string().min(1),
  sequence_number: NonNegativeIntegerSchema,
  nonce: z.string().min(1),
  sent_at: z.string().min(1),
  body: InnerEnvelopeSchema,
  signature: z.string().min(1),
});
export type OuterEnvelope = z.infer<typeof OuterEnvelopeSchema>;

export function decodeB64url(v: string): Buffer | null {
  if (!/^[A-Za-z0-9_-]+$/.test(v)) {
    return null;
  }
  try {
    return Buffer.from(v, "base64url");
  } catch {
    return null;
  }
}

/**
 * SPEC-025 §Data contracts §2 — the renewal request: SPEC-003's outer envelope with a body of
 * its own, the new raw Ed25519 public key, and `new_key_signature`, by the new key over the
 * same bytes as `signature`.
 */
export const RenewRequestSchema = z.object({
  outer_envelope_version: z.string().min(1),
  agent_id: z.string().min(1),
  sequence_number: NonNegativeIntegerSchema,
  nonce: z.string().min(1),
  sent_at: z.string().min(1),
  body: z.object({
    renew_version: z.literal("1"),
    new_agent_pubkey: z.string().refine((v) => decodeB64url(v)?.length === 32, {
      message: "new_agent_pubkey must be a base64url-encoded 32-byte key",
    }),
  }),
  signature: z.string().min(1),
  new_key_signature: z.string().min(1),
});
export type RenewRequest = z.infer<typeof RenewRequestSchema>;
