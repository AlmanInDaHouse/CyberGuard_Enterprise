// What record-events.test.ts keeps of an hour of ordinary use, for the triage's evaluation (SPEC-039
// Amendment 2026-12-29): the rows that the AI's reader would read, and what running since before the
// recording a parent can be looked up in. The files hold command lines, so they go to a folder of
// the computer's own that the caller names, and only counts are ever printed.
import { execFileSync } from "node:child_process";
import { closeSync, openSync, writeFileSync, writeSync } from "node:fs";
import { hostname } from "node:os";
import { join } from "node:path";
import { createClient } from "@clickhouse/client";
import type { Config } from "../../src/config.js";

/** The columns of the view `cyberguard_ai.cges_events` (SPEC-039 §Data contracts §3), but for the
 *  org, the agent and the arrival, which the evaluation gives anew, and the platform (SPEC-042), whose
 *  default is a recording's: Windows'. */
export const RECORDED_COLUMNS = [
  "event_id",
  "class_uid",
  "activity_id",
  "time",
  "process_pid",
  "process_uid",
  "process_name",
  "image_file_name",
  "process_parent_pid",
  "process_command_line",
  "process_user_uid",
  "process_cmd_line_redacted",
  "process_cmd_line_possibly_truncated",
  "process_kernel_record_unavailable",
  "src_ip",
  "src_port",
  "dst_ip",
  "dst_port",
  "net_protocol",
  "net_direction",
  "user_uid",
  "user_name",
  "user_domain",
  "logon_type_id",
  "status_id",
  "status_code",
  "status_detail",
  "auth_protocol",
  "src_hostname",
] as const;

/** The three files of a recording. */
export const RECORD_FILES = {
  events: "events.jsonl",
  processes: "processes.json",
  facts: "facts.json",
} as const;

/** A process that ran when the recording began. Its command line is not asked for. */
export interface RunningProcess {
  pid: number;
  parent: number;
  name: string;
  image: string | null;
  /** When it started, ISO 8601 in UTC; `null` for the few that do not say. */
  started: string | null;
}

/** Of Windows, by CIM. The names and the places alone. */
export function runningProcesses(): RunningProcess[] {
  const script = [
    "$ErrorActionPreference = 'Stop'",
    "[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)",
    "ConvertTo-Json -Compress -InputObject @(Get-CimInstance Win32_Process -Property ProcessId,ParentProcessId,Name,ExecutablePath,CreationDate | ForEach-Object { [pscustomobject]@{ pid = [long]$_.ProcessId; parent = [long]$_.ParentProcessId; name = $_.Name; image = $_.ExecutablePath; started = $(if ($_.CreationDate) { $_.CreationDate.ToUniversalTime().ToString('o') } else { $null }) } })",
  ].join("; ");
  const out = execFileSync(
    "powershell.exe",
    ["-NoProfile", "-NonInteractive", "-Command", script],
    {
      encoding: "utf8",
      maxBuffer: 64 * 1024 * 1024,
      stdio: ["ignore", "pipe", "ignore"],
    },
  );
  return JSON.parse(out) as RunningProcess[];
}

/** What the reader knows of the computer beside its events, and the processes that are the
 *  recording's own. */
export interface RecordingFacts {
  hostname: string;
  time_zone: string;
  /** The recorder's own processes: they and what they start are nobody's ordinary use. */
  recorder: number[];
  minutes: number;
}

export function writeSurroundings(
  dir: string,
  running: readonly RunningProcess[],
  facts: Omit<RecordingFacts, "hostname" | "time_zone">,
): void {
  const all: RecordingFacts = {
    hostname: hostname(),
    time_zone: Intl.DateTimeFormat().resolvedOptions().timeZone,
    ...facts,
  };
  // `wx`: a recording never takes the place of another.
  writeFileSync(join(dir, RECORD_FILES.processes), JSON.stringify(running), { flag: "wx" });
  writeFileSync(join(dir, RECORD_FILES.facts), `${JSON.stringify(all, null, 2)}\n`, { flag: "wx" });
}

/** The agent's rows, in the order they happened, one a line. Returns how many. */
export async function recordEvents(config: Config, agentId: string, dir: string): Promise<number> {
  const ch = createClient({
    url: config.INGEST_CH_URL,
    username: config.INGEST_CH_USER,
    password: config.INGEST_CH_PASSWORD,
    database: config.INGEST_CH_DB,
  });
  const file = openSync(join(dir, RECORD_FILES.events), "wx");
  try {
    const rs = await ch.query({
      query: `
        SELECT ${RECORDED_COLUMNS.join(", ")}
        FROM cges_events FINAL
        WHERE agent_id = {agent_id:UUID} AND class_uid IN (1007, 4001, 3002)
        ORDER BY time, event_id`,
      query_params: { agent_id: agentId },
      format: "JSONEachRow",
    });
    let rows = 0;
    for await (const batch of rs.stream()) {
      for (const row of batch) writeSync(file, `${row.text}\n`);
      rows += batch.length;
    }
    return rows;
  } finally {
    closeSync(file);
    await ch.close();
  }
}
