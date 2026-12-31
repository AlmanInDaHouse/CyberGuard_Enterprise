import type { FastifyInstance } from "fastify";
import {
  type AgentPlatform,
  agentPlatform,
  agentRowText,
  authenticateAgentRequest,
  nextProcessStarts,
  raiseCopySignal,
  serialOf,
} from "../agent-request.js";
import { dueCommands, recordAgentResponse } from "../response/channel.js";
import {
  type CgesEvent,
  HostStateSchema,
  OuterEnvelopeSchema,
  wellFormedStrings,
} from "../schemas.js";
import type { Services } from "../services.js";
import { silenceColumns, silenceValues } from "../silence/reading.js";
import { type Isolation, insertIsolating, isStateError } from "./isolate.js";

const DAY_NS = 86_400_000_000_000n;
const DAYS_PER_INSERT = 100;

/**
 * The settings of the inserts into `cges_events` and `cges_quarantine` (SPEC-021 §Operational
 * §5): neither has an entry in `system.query_log`, whose `exception` would keep the row of one
 * ClickHouse refuses, a command line and a user's SID in it.
 */
const ELEMENT_INSERT_SETTINGS = { log_queries: 0 } as const;

/**
 * The rows of `events`, in blocks of at most 100 days of `time`, in the order of the days
 * (SPEC-017 Amendment 2026-12-08, item 3): ClickHouse refuses an insert into more than 100
 * partitions, and `cges_events` is partitioned by the org and the day.
 */
function blocksOfDays<T>(events: CgesEvent[], rows: T[]): T[][] {
  const days = new Map<bigint, T[]>();
  events.forEach((cgesEvent, i) => {
    const day = BigInt(cgesEvent.time) / DAY_NS;
    const row = rows[i] as T;
    const list = days.get(day);
    if (list === undefined) {
      days.set(day, [row]);
    } else {
      list.push(row);
    }
  });
  const ordered = [...days.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const blocks: T[][] = [];
  for (let i = 0; i < ordered.length; i += DAYS_PER_INSERT) {
    blocks.push(ordered.slice(i, i + DAYS_PER_INSERT).flatMap((day) => days.get(day) ?? []));
  }
  return blocks;
}

/** The request's `body.events` as sent, before the schema's parse: what an element kept apart
 *  is kept as (SPEC-017 Amendment 2026-12-08, the second, item 4). */
function rawElements(requestBody: unknown): unknown[] {
  const events = (requestBody as { body?: { events?: unknown } } | null)?.body?.events;
  return Array.isArray(events) ? events : [];
}

/** RFC3339 (`...T...Z`) → ClickHouse DateTime64 input (`YYYY-MM-DD HH:MM:SS.fff`). */
function toChDateTime(iso: string): string {
  return new Date(iso).toISOString().replace("T", " ").replace("Z", "");
}

/**
 * Convert string-encoded Unix nanoseconds to ClickHouse DateTime64(9, 'UTC')
 * literal format. Uses BigInt to preserve full u64 precision (nanosecond
 * timestamps for 2024+ exceed Number.MAX_SAFE_INTEGER = 2^53).
 *
 * Input: decimal string of nanoseconds (e.g. "1779997630000000100").
 * Output: "YYYY-MM-DD HH:MM:SS.nnnnnnnnn" per the existing `toChDateTime`
 * convention.
 */
function stringNanosToChDateTime(nanos: string): string {
  const bn = BigInt(nanos);
  const millis = Number(bn / 1_000_000n);
  const fractionalNanos = Number(bn % 1_000_000_000n);
  const isoMs = new Date(millis).toISOString();
  // isoMs format: "YYYY-MM-DDTHH:MM:SS.mmmZ"
  // ClickHouse format: "YYYY-MM-DD HH:MM:SS.nnnnnnnnn"
  const datePart = isoMs.slice(0, 10);
  const timePart = isoMs.slice(11, 19);
  const nineDigitNanos = String(fractionalNanos).padStart(9, "0");
  return `${datePart} ${timePart}.${nineDigitNanos}`;
}

/**
 * Whether an agent of `platform` may send `event` (SPEC-042 §Data contracts §3): one of `linux` the
 * logons of Linux alone, one of `windows` all but those, and any other nothing. A user of digits
 * alone is an account of Linux: Windows' is a SID.
 */
function maySend(platform: AgentPlatform, event: CgesEvent): boolean {
  const linuxLogon = event.class_uid === 3002 && event.service !== undefined;
  if (platform !== "windows") return platform === "linux" && linuxLogon;
  return !linuxLogon && !(event.class_uid === 3002 && /^[0-9]+$/.test(event.user.uid));
}

/**
 * One `cges_events` row for one events[] element, by its class (SPEC-019 §Data
 * contracts). A Process Activity row sets the process columns, its line, its user's SID and
 * the three markers among them (SPEC-021 §Data contracts §4); a marker its element lacks is
 * left out, so that the row takes the column's default; its six network columns
 * keep their defaults. A Network Activity row sets the columns every class shares,
 * the process it belongs to (`process_uid` '' when the element has no uid, and
 * `process_name` '') and the six network columns; the other process columns keep
 * their defaults. Every column without a default is sent (§Operational §6), and the platform
 * the agent enrolled as, on every class (SPEC-042 §Data contracts §2).
 */
function cgesEventRow(
  agentId: string,
  orgId: string,
  platform: AgentPlatform,
  cgesEvent: CgesEvent,
): Record<string, unknown> {
  if (cgesEvent.class_uid === 3002) {
    // SPEC-020 §Data contracts: the process columns without a default are set
    // empty; the source's address goes to src_ip, beside SPEC-019's. A logon of Linux has
    // three columns of its own, and none of Windows' codes, token or host name (SPEC-042
    // §Data contracts §4).
    const ofLinux = cgesEvent.service !== undefined;
    return {
      agent_id: agentId,
      org_id: orgId,
      platform,
      event_id: cgesEvent.event_id,
      class_uid: cgesEvent.class_uid,
      activity_id: cgesEvent.activity_id,
      process_pid: 0,
      process_uid: "",
      process_name: "",
      src_ip: cgesEvent.src_endpoint?.ip ?? "",
      user_uid: cgesEvent.user.uid,
      user_name: cgesEvent.user.name,
      user_domain: cgesEvent.user.domain,
      logon_type_id: cgesEvent.logon_type_id,
      status_id: cgesEvent.status_id,
      status_code: cgesEvent.status_code ?? "",
      status_detail: cgesEvent.status_detail ?? "",
      auth_protocol: cgesEvent.auth_protocol,
      auth_protocol_id: cgesEvent.auth_protocol_id,
      src_hostname: ofLinux ? "" : (cgesEvent.src_endpoint?.hostname ?? ""),
      elevated_token: cgesEvent.cg_elevated_token ?? null,
      logon_service: cgesEvent.service?.name ?? "",
      logon_outcome: ofLinux ? (cgesEvent.cg_logon_outcome ?? "") : "",
      logon_target_user: ofLinux ? (cgesEvent.cg_target_user?.name ?? "") : "",
      time: stringNanosToChDateTime(cgesEvent.time),
    };
  }
  if (cgesEvent.class_uid === 4001) {
    return {
      agent_id: agentId,
      org_id: orgId,
      platform,
      event_id: cgesEvent.event_id,
      class_uid: cgesEvent.class_uid,
      activity_id: cgesEvent.activity_id,
      process_pid: cgesEvent.actor.process.pid,
      process_uid: cgesEvent.actor.process.uid ?? "",
      process_name: "",
      src_ip: cgesEvent.src_endpoint.ip,
      src_port: cgesEvent.src_endpoint.port,
      dst_ip: cgesEvent.dst_endpoint.ip,
      dst_port: cgesEvent.dst_endpoint.port,
      net_protocol: cgesEvent.connection_info.protocol_name,
      net_direction: cgesEvent.connection_info.direction,
      time: stringNanosToChDateTime(cgesEvent.time),
    };
  }
  return {
    agent_id: agentId,
    org_id: orgId,
    platform,
    event_id: cgesEvent.event_id,
    class_uid: cgesEvent.class_uid,
    activity_id: cgesEvent.activity_id,
    process_pid: cgesEvent.process.pid,
    process_uid: cgesEvent.process.uid,
    process_name: cgesEvent.process.name,
    process_created_time:
      cgesEvent.process.created_time === null
        ? null
        : stringNanosToChDateTime(cgesEvent.process.created_time),
    process_kernel_created_time:
      cgesEvent.process.cg_kernel_created_time === undefined
        ? null
        : stringNanosToChDateTime(cgesEvent.process.cg_kernel_created_time),
    process_exit_code: cgesEvent.process.exit_code ?? null,
    process_parent_pid: cgesEvent.process.parent_pid,
    process_command_line: cgesEvent.process.command_line,
    process_user_uid: cgesEvent.process.user?.uid ?? "",
    process_cmd_line_redacted: cgesEvent.process.cg_cmd_line_redacted,
    process_cmd_line_possibly_truncated: cgesEvent.process.cg_cmd_line_possibly_truncated,
    process_kernel_record_unavailable: cgesEvent.process.cg_kernel_record_unavailable,
    subject_user_sid: "",
    image_file_name: cgesEvent.process.image_file_name,
    time: stringNanosToChDateTime(cgesEvent.time),
  };
}

/**
 * The fields of the insert-failure log line (SPEC-020 §Operational §7): the error's
 * name, code and type, never its message, which ClickHouse fills with the row it
 * could not parse — a logon's user name, a process's command line.
 */
export function insertFailureLogFields(e: unknown): {
  err_name: string;
  err_code: string | null;
  err_type: string | null;
} {
  const err = (e ?? {}) as { name?: unknown; code?: unknown; type?: unknown };
  const code = err.code;
  return {
    err_name: typeof err.name === "string" ? err.name : "unknown",
    err_code: typeof code === "string" ? code : typeof code === "number" ? String(code) : null,
    err_type: typeof err.type === "string" ? err.type : null,
  };
}

function isConnectivityError(e: unknown): boolean {
  const code = (e as { code?: string }).code;
  return (
    code === "ECONNREFUSED" ||
    code === "ETIMEDOUT" ||
    code === "ENOTFOUND" ||
    /terminat|connection|ECONN|timed out/i.test(String((e as { message?: string }).message ?? ""))
  );
}

/**
 * `POST /v1/agents/heartbeat` (mTLS). SPEC-004 FR-009–FR-012 with the FR-010
 * validation order and the §Behavior cross-store partial-failure forks, as SPEC-025
 * §Operational §2 and §3 amend them: the agent's row read once, its revocation and the
 * certificate it presents checked before the nonce is spent, every row it writes under the
 * row's org, and its first accepted request under its pending certificate making that
 * certificate the agent's. The mTLS handshake (FR-008) is enforced by Node TLS before this
 * handler runs. For an agent with the response channel, what it reports is recorded before any
 * insert, and each answer from there on, whatever its status, carries its orders (SPEC-037
 * §Operational §3).
 *
 * Each failure of a store that keeps the agent's `last_seen` from moving, every `500` included,
 * starts the health guard of the silent agents again (SPEC-036 §Operational §2); a refusal of the
 * client's request does not, nor an element kept apart, nor a promotion not recorded.
 */
export function registerHeartbeatRoutes(app: FastifyInstance, services: Services): void {
  const { pool, ch } = services;

  // An error outside every catch of the route, which Fastify answers `500`.
  const onError = async (_req: unknown, _reply: unknown, error: { statusCode?: number }) => {
    if ((error.statusCode ?? 500) >= 500) services.health.reset();
  };

  app.post("/v1/agents/heartbeat", { onError }, async (req, reply) => {
    // FR-009: structural validation.
    const parsed = OuterEnvelopeSchema.safeParse(req.body);
    if (!parsed.success || !wellFormedStrings(req.body)) {
      req.log.warn({ reason: "invalid_request", response_status: 400 }, "heartbeat rejected");
      return reply.code(400).send({ error: "invalid_request" });
    }
    const env = parsed.data;

    // SPEC-025 §Operational §2: the CN, the row, the revocation and the certificate, then
    // FR-010's timestamp, nonce and signature.
    const checked = await authenticateAgentRequest({
      req,
      reply,
      services,
      agentId: env.agent_id,
      sentAt: env.sent_at,
      nonce: env.nonce,
      signature: env.signature,
      signed: req.body as Record<string, unknown>,
      rejected: "heartbeat rejected",
    });
    if (checked === null) return reply;
    const { row, presented } = checked;

    // SPEC-042 §Data contracts §3: an agent sends the events its platform may. One it may not refuses
    // the request whole, before anything is written.
    const refused = env.body.events.find((event) => !maySend(row.enrolled_platform, event));
    if (refused !== undefined) {
      req.log.warn(
        {
          agent_id: env.agent_id,
          reason: "event_not_of_platform",
          class_uid: refused.class_uid,
          platform: row.enrolled_platform,
          response_status: 400,
        },
        "heartbeat rejected",
      );
      return reply.code(400).send({ error: "invalid_request" });
    }

    // SPEC-037 §Operational §3: the agent's state and its reports, then its orders, for a body of
    // an agent with the channel, before anything is inserted: a 2xx means that the reports it
    // answers are recorded, and an order reaches its host while ClickHouse is down.
    let commands: unknown[] = [];
    if (env.body.command_state !== undefined) {
      try {
        await recordAgentResponse({
          pool,
          log: req.log,
          agentId: env.agent_id,
          row,
          state: env.body.command_state,
          results: env.body.command_results,
        });
      } catch (err) {
        services.health.reset();
        req.log.error({ backend: "postgres", error: String(err) }, "backend unavailable");
        return reply.code(503).send({ error: "unavailable" });
      }
      if (env.body.status !== "going_offline") {
        commands = await dueCommands(pool, req.log, env.agent_id);
      }
    }
    /** An answer's body, with the orders when there are any (§Data contracts §3). */
    const withCommands = (body: Record<string, string>) =>
      commands.length === 0 ? body : { ...body, commands };

    // FR-010 step 6 / §Behavior cross-store order: ClickHouse insert
    // (synchronous, SHOULD-2) → Postgres.
    try {
      await ch.insert({
        table: "heartbeats",
        format: "JSONEachRow",
        values: [
          {
            agent_id: env.agent_id,
            sequence_number: env.body.sequence_number,
            inner_sent_at: toChDateTime(env.body.sent_at),
            outer_sent_at: toChDateTime(env.sent_at),
            status: env.body.status,
            uptime_seconds: env.body.uptime_seconds,
            nonce: env.nonce,
          },
        ],
      });
    } catch (err) {
      // Nonce already burned in Redis; the heartbeat is lost (accepted data
      // loss). The agent retries next interval with a fresh nonce.
      services.health.reset();
      req.log.error({ backend: "clickhouse", error: String(err) }, "backend unavailable");
      return reply.code(503).send(withCommands({ error: "unavailable" }));
    }

    // SPEC-005 events[] persistence path. Inserts to cges_events per the
    // FR-010 step 6 cross-store ordering: nonce SETNX → heartbeats insert
    // → cges_events insert → the agent's row UPDATE. Each row carries the
    // agent's org, read from its row (SPEC-025 §Operational §2).
    //
    // Empty events[] (SPEC-001/002/003 backward-compat envelopes) short-
    // circuits; no ClickHouse round-trip. Otherwise a lost connection or one of
    // ClickHouse's errors about its own state → 503 with Retry-After: 5; another
    // failure isolates the elements ClickHouse refuses and keeps them apart, or
    // ends with 500 and the error logged (SPEC-017 Amendment 2026-12-08, the
    // second). Failure here returns BEFORE the agent's row is updated, so a
    // pending certificate is not promoted; the nonce in Redis is already burned
    // (accepted data loss on retry per the existing cross-store policy).
    if (env.body.events.length > 0) {
      let isolation: Isolation<number>;
      try {
        const rows = env.body.events.map((cgesEvent) =>
          cgesEventRow(env.agent_id, row.org_id, row.enrolled_platform, cgesEvent),
        );
        const indexes = env.body.events.map((_, i) => i);
        isolation = await insertIsolating(
          blocksOfDays(env.body.events, indexes),
          (block) =>
            ch
              .insert({
                table: "cges_events",
                format: "JSONEachRow",
                values: block.map((i) => rows[i]),
                clickhouse_settings: ELEMENT_INSERT_SETTINGS,
              })
              .then(() => undefined),
          isConnectivityError,
        );
      } catch (e) {
        isolation = { kind: "failed", error: e };
      }
      if (isolation.kind === "settled" && isolation.keptApart.length > 0) {
        const sent = rawElements(req.body);
        const keptApart = isolation.keptApart.map(({ row: i, error }) => {
          const cgesEvent = env.body.events[i] as CgesEvent;
          const fields = insertFailureLogFields(error);
          return {
            org_id: row.org_id,
            agent_id: env.agent_id,
            sequence_number: env.body.sequence_number,
            event_id: cgesEvent.event_id,
            class_uid: cgesEvent.class_uid,
            error_code: fields.err_code ?? "",
            error_type: fields.err_type ?? "",
            element: Buffer.from(JSON.stringify(sent[i]), "utf8").toString("base64"),
          };
        });
        try {
          await ch.insert({
            table: "cges_quarantine",
            format: "JSONEachRow",
            values: keptApart,
            clickhouse_settings: ELEMENT_INSERT_SETTINGS,
          });
          for (const kept of keptApart) {
            req.log.error(
              {
                agent_id: kept.agent_id,
                org_id: kept.org_id,
                sequence_number: kept.sequence_number,
                event_id: kept.event_id,
                class_uid: kept.class_uid,
                err_code: kept.error_code,
                err_type: kept.error_type,
              },
              "cges_events element kept apart",
            );
          }
        } catch (e) {
          isolation =
            isConnectivityError(e) || isStateError(e)
              ? { kind: "unavailable", error: e }
              : { kind: "failed", error: e };
        }
      }
      if (isolation.kind !== "settled") services.health.reset();
      if (isolation.kind === "unavailable") {
        reply.header("Retry-After", "5");
        return reply.code(503).send(
          withCommands({
            error: "cges_events persistence unavailable; retry",
          }),
        );
      }
      if (isolation.kind === "failed") {
        req.log.error(insertFailureLogFields(isolation.error), "cges_events insert failed");
        return reply.code(500).send(
          withCommands({
            error: "cges_events insert failed",
          }),
        );
      }
    }

    // SPEC-036 Amendment 2026-12-25 §1: what the agent says of its computer. A member of another
    // form is a defect of our own agent's or a newer one's word: logged, and taken as absent.
    const hostState = HostStateSchema.safeParse(env.body.host_state);
    if (!hostState.success && env.body.host_state !== undefined) {
      req.log.warn(
        { agent_id: env.agent_id, reason: "malformed_host_state" },
        "host state dropped",
      );
    }

    // The agent's row, in one statement (SPEC-025 §Operational §2): last_seen, what the agent
    // block carries, the process columns of §6, and what the request says of the agent's silences
    // (SPEC-036 Amendment 2026-12-25 §3); under the pending certificate, also its promotion, by a
    // compare-and-set on the agent's certificate and the pending one (§3).
    const agent = env.body.agent;
    const startMs = new Date(env.body.sent_at).getTime() - env.body.uptime_seconds * 1000;
    const starts = Number.isFinite(startMs)
      ? nextProcessStarts(row, startMs)
      : {
          processStartedAt: row.process_started_at,
          previousProcessStartedAt: row.previous_process_started_at,
          interleaved: false,
        };
    const promote = presented.kind === "pending";
    let recorded = false;
    try {
      const params: unknown[] = [
        env.agent_id,
        agentRowText(agent.agent_hostname),
        agentRowText(agent.agent_platform),
        agentRowText(agent.agent_version),
        starts.processStartedAt,
        starts.previousProcessStartedAt,
        ...silenceValues(hostState.success ? hostState.data : null),
      ];
      let text = `UPDATE agents
            SET last_seen = now(), hostname = $2, platform = $3, agent_version = $4,
                process_started_at = $5, previous_process_started_at = $6, ${silenceColumns(7)}`;
      if (promote) {
        params.push(
          Buffer.from(presented.key),
          presented.certPem,
          presented.notAfter,
          row.cert_pem,
        );
        text += `, pubkey = $11, cert_pem = $12, expires_at = $13, pending_cert_pem = NULL
          WHERE agent_id = $1 AND cert_pem = $14 AND pending_cert_pem = $12`;
      } else {
        text += " WHERE agent_id = $1";
      }
      const updated = await pool.query(text, params);
      recorded = updated.rowCount === 1;
    } catch (err) {
      services.health.reset();
      req.log.warn({ agent_id: env.agent_id, error: String(err) }, "agent row update failed");
    }

    if (promote) {
      // A 2xx under the pending certificate always means it is the agent's (§3): a promotion
      // the database did not record answers 503, and the next request is compared afresh.
      if (!recorded) {
        req.log.warn(
          { agent_id: env.agent_id, reason: "promotion_not_recorded", response_status: 503 },
          "heartbeat rejected",
        );
        return reply.code(503).send(withCommands({ error: "unavailable" }));
      }
      req.log.info(
        {
          agent_id: env.agent_id,
          old_serial: serialOf(row.cert_pem),
          new_serial: serialOf(presented.certPem),
        },
        "agent certificate promoted",
      );
    }
    // Otherwise the row is a denormalized cache; ClickHouse is the source of truth, so a
    // failure here still returns 200 (SPEC-004 §Behavior cross-store, third fork).
    if (recorded && starts.interleaved && row.duplicate_signal === null) {
      await raiseCopySignal(pool, req.log, env.agent_id, "interleaved_process");
    }
    // SPEC-042 §Operational §2: said when what the agent says of its platform changes, which the row
    // held until now, and not at every heartbeat. It refuses nothing.
    const said = agentPlatform(agent.agent_platform);
    const before = row.platform === null ? null : agentPlatform(row.platform);
    if (recorded && said !== row.enrolled_platform && said !== before) {
      req.log.warn(
        {
          agent_id: env.agent_id,
          enrolled_platform: row.enrolled_platform,
          said_platform: said,
        },
        "agent platform differs from its enrollment",
      );
    }

    req.log.info(
      { agent_id: env.agent_id, sequence_number: env.body.sequence_number, response_status: 200 },
      "heartbeat accepted",
    );
    return reply.code(200).send(withCommands({ status: "ok" }));
  });
}
