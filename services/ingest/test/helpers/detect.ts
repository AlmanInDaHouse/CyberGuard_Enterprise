import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import type { Config } from "../../src/config.js";
import type {
  DetectConfig,
  NormalizedEvent,
  NormalizedProcessEvent,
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
