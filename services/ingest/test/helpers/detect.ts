import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { type ClickHouseClient, createClient } from "@clickhouse/client";
import pg from "pg";
import type { Config } from "../../src/config.js";
import type {
  DetectConfig,
  DetectStores,
  NormalizedEvent,
  NormalizedProcessEvent,
  SigmaRule,
} from "../../src/detect/types.js";

const here = dirname(fileURLToPath(import.meta.url));

/** Repo-root `rules/windows/` directory (SPEC-006 §Operational; ADR-0002 Rule 6). */
export const RULES_WINDOWS_DIR = join(here, "..", "..", "..", "..", "rules", "windows");

/** SPEC-030's sixteen new rules (§Data contracts §7, P1 to P11, N5 and L4 to L7). */
export const NEW_RULES: readonly string[] = [
  "rule.uac_bypass_helper_spawns_child",
  "rule.web_or_db_server_spawns_shell",
  "rule.remote_execution_parent_spawns_shell",
  "rule.browser_or_reader_spawns_shell",
  "rule.backup_destruction_binary_from_script_parent",
  "rule.anti_forensics_binary_from_remote_parent",
  "rule.offensive_discovery_tool_names",
  "rule.credential_dumping_dual_use_tools",
  "rule.exfiltration_and_tunnel_tool_names",
  "rule.script_host_spawns_lolbin",
  "rule.script_host_spawns_persistence_tool",
  "rule.inbound_remote_admin_from_public_ip",
  "rule.rdp_logon_from_public_ip",
  "rule.network_logon_from_public_ip",
  "rule.logon_attempt_on_locked_out_account",
  "rule.new_credentials_logon",
];

/** SPEC-034's eight wave-2 rules (§Data contracts §6): N1 to N4, N6, L1 to L3. */
export const WAVE2_RULES: readonly string[] = [
  "rule.lolbin_or_script_host_outbound_public",
  "rule.office_outbound_nonweb_port_public",
  "rule.outbound_to_c2_typical_port",
  "rule.remote_admin_port_from_unexpected_process",
  "rule.internal_host_sweep",
  "rule.failed_logon_burst_from_source",
  "rule.password_spray_from_source",
  "rule.logon_success_after_failures",
];

/** SPEC-035's twelve wave-A rules (§Data contracts §1): A1 to A12. */
export const WAVE_A_RULES: readonly string[] = [
  "rule.proxy_binary_spawns_shell",
  "rule.mmc_spawns_shell",
  "rule.office_or_script_host_spawns_compiler",
  "rule.office_or_hta_spawns_discovery_command",
  "rule.office_or_reader_spawns_from_user_writable_folder",
  "rule.browser_launches_downloaded_executable",
  "rule.exec_from_archive_temp_folder",
  "rule.remote_access_tool_execution",
  "rule.powershell_outbound_nonweb_port_public",
  "rule.non_network_binary_outbound_public",
  "rule.outbound_smb_to_public_ip",
  "rule.failed_logon_restricted_account",
];

/**
 * A row of SPEC-040 §Data contracts §4: the rule's id, its level, its severity_id, its score, its
 * tactics and its techniques. Its category is process_creation.
 */
export type CommandLineRule = readonly [
  id: string,
  level: string,
  severityId: number,
  score: number,
  tactics: readonly string[],
  techniques: readonly string[],
];

/**
 * SPEC-040's rules over the command line (§Data contracts §4), C1 to C23: the one table of them.
 * rules-ac-001 reads each row's values, rules-ac-003 its two scenarios, and each asks that the
 * rules that read the line be exactly these.
 */
export const COMMAND_LINE_RULES: readonly CommandLineRule[] = [
  ["rule.pasted_command_from_explorer", "high", 4, 0.8, ["execution"], ["T1204.004", "T1059.001"]],
  [
    "rule.powershell_encoded_command",
    "medium",
    3,
    0.6,
    ["defense-evasion", "execution"],
    ["T1027.010", "T1059.001"],
  ],
  [
    "rule.powershell_hidden_window",
    "medium",
    3,
    0.5,
    ["defense-evasion", "execution"],
    ["T1564.003", "T1059.001"],
  ],
  [
    "rule.powershell_downloads_and_runs",
    "high",
    4,
    0.75,
    ["execution", "command-and-control"],
    ["T1059.001", "T1105"],
  ],
  [
    "rule.powershell_runs_decoded_text",
    "high",
    4,
    0.7,
    ["defense-evasion", "execution"],
    ["T1140", "T1620"],
  ],
  [
    "rule.windows_tool_downloads_file",
    "medium",
    3,
    0.6,
    ["command-and-control"],
    ["T1105", "T1197"],
  ],
  [
    "rule.signed_tool_runs_remote_content",
    "high",
    4,
    0.75,
    ["defense-evasion", "execution"],
    ["T1218.005", "T1218.007", "T1218.010", "T1218.011"],
  ],
  ["rule.recovery_deleted_or_disabled", "high", 4, 0.85, ["impact"], ["T1490"]],
  ["rule.antivirus_turned_off", "high", 4, 0.75, ["defense-evasion"], ["T1562.001"]],
  ["rule.antivirus_exclusion_added", "medium", 3, 0.55, ["defense-evasion"], ["T1562.001"]],
  ["rule.firewall_turned_off", "high", 4, 0.7, ["defense-evasion"], ["T1562.004"]],
  [
    "rule.event_logs_cleared_or_disabled",
    "high",
    4,
    0.75,
    ["defense-evasion"],
    ["T1070.001", "T1562.002"],
  ],
  ["rule.credential_memory_dump_command", "high", 4, 0.9, ["credential-access"], ["T1003.001"]],
  [
    "rule.credential_store_copied",
    "high",
    4,
    0.85,
    ["credential-access"],
    ["T1003.002", "T1003.003"],
  ],
  [
    "rule.scheduled_task_runs_script",
    "medium",
    3,
    0.6,
    ["persistence", "execution"],
    ["T1053.005"],
  ],
  [
    "rule.service_runs_shell_or_user_file",
    "medium",
    3,
    0.65,
    ["persistence", "privilege-escalation"],
    ["T1543.003"],
  ],
  [
    "rule.autostart_registry_value_set",
    "medium",
    3,
    0.55,
    ["persistence"],
    ["T1547.001", "T1547.004", "T1546.012"],
  ],
  [
    "rule.account_created_from_command_line",
    "medium",
    3,
    0.55,
    ["persistence"],
    ["T1136.001", "T1136.002"],
  ],
  [
    "rule.account_added_to_administrators",
    "medium",
    3,
    0.65,
    ["persistence", "privilege-escalation"],
    ["T1098.007"],
  ],
  [
    "rule.command_run_on_another_computer",
    "medium",
    3,
    0.6,
    ["lateral-movement", "execution"],
    ["T1021.002", "T1021.006", "T1047", "T1569.002"],
  ],
  ["rule.admin_share_used", "medium", 3, 0.5, ["lateral-movement"], ["T1021.002"]],
  ["rule.data_sent_from_command_line", "medium", 3, 0.55, ["exfiltration"], ["T1048", "T1567.002"]],
  [
    "rule.tunnel_opened_from_command_line",
    "medium",
    3,
    0.6,
    ["command-and-control"],
    ["T1572", "T1090.001"],
  ],
];

/** Whether `rule` reads the command line (SPEC-040 §Data contracts §1). */
export const readsLine = (rule: SigmaRule): boolean =>
  rule.blocks.some((b) => b.fields.some((f) => f.kind === "line"));

/** The four of SPEC-034's that carry a correlation block (N6, L1 to L3). */
export const WAVE2_CORRELATION_RULES: readonly string[] = [
  "rule.internal_host_sweep",
  "rule.failed_logon_burst_from_source",
  "rule.password_spray_from_source",
  "rule.logon_success_after_failures",
];

/**
 * Build the DetectConfig the detection slice consumes for one cycle. The settle
 * margin is 0 (SPEC-018 §Operational §2: tests may inject it): the synthetic
 * tests insert in series and each INSERT has returned, so it is visible, before
 * the cycle reads; no insert is in flight for the margin to wait out. A test that
 * needs the production margin builds its config with driver.ts buildDetectConfig.
 */
export function detectConfig(ingest: Config, orgId = "default"): DetectConfig {
  return {
    ingest,
    orgId,
    rulesDir: RULES_WINDOWS_DIR,
    settleMarginMs: 0,
  };
}

/**
 * The process events (class 1007) of a forward read, whose events are of three
 * classes since SPEC-030 §Data contracts §1: the type a test that reads a process's
 * members narrows to.
 */
export function processEvents(events: readonly NormalizedEvent[]): NormalizedProcessEvent[] {
  return events.filter((e): e is NormalizedProcessEvent => e.classUid === 1007);
}

/** Stores a cycle runs on whose ClickHouse client records the text of each query it sends. */
export interface SpiedStores {
  stores: DetectStores;
  /** Each query's text, in the order it was sent. */
  queries: string[];
  /**
   * When set, a query whose text it accepts rejects before it is sent, with this error, once
   * per call of `failNext`.
   */
  failNext(match: (query: string) => boolean): void;
  close(): Promise<void>;
}

/** A Postgres pool and a ClickHouse client for a cycle, the client's queries recorded. */
export function spiedStores(config: Config): SpiedStores {
  const ch = createClient({
    url: config.INGEST_CH_URL,
    username: config.INGEST_CH_USER,
    password: config.INGEST_CH_PASSWORD,
    database: config.INGEST_CH_DB,
  });
  const pool = new pg.Pool({ connectionString: config.INGEST_PG_URL });
  const queries: string[] = [];
  let failing: ((query: string) => boolean) | null = null;
  const spy = new Proxy(ch, {
    get(target, prop, receiver) {
      if (prop !== "query") return Reflect.get(target, prop, receiver);
      return (params: Parameters<ClickHouseClient["query"]>[0]) => {
        queries.push(params.query);
        if (failing?.(params.query)) {
          failing = null;
          return Promise.reject(new Error("a test's injected ClickHouse failure"));
        }
        return target.query(params);
      };
    },
  });
  return {
    stores: { pool, ch: spy },
    queries,
    failNext(match) {
      failing = match;
    },
    async close() {
      await ch.close();
      await pool.end();
    },
  };
}
