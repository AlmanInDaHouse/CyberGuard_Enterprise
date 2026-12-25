// Compares an endpoint's Security-log logon records with the agent's logon rows on the server,
// for E7 (#50) and E13's domain controller in step 7's validation plan
// (docs/product/validation-plan.md:625-635, :123, :715-716). On the development host, where the
// evidence comes back (:465-467):
//
//   node compare-logons.mjs --endpoint <logon-records.jsonl> --server <logons-*.jsonl> [--split <ms>]
//
// The endpoint's file is the one e7-eventlog-restart.ps1 or e13-dc-logons.ps1 wrote: one JSON
// line per 4624 or 4625 record of its window, marked unusable or excluded by the agent's own
// rules (agent/cg-agent/src/logon/mod.rs:134-150, :195-205). The server's file is
// lab-server-reading.sh's `logons` reading of the same window. A record and a row are the same
// logon when the record's TimeCreated (the agent's `time`, to 100 ns), its TargetUserSid (the
// row's user_uid) and its outcome (4624 or 4625, the row's status_id 1 or 2,
// agent/cg-agent/src/cges/emit.rs:210) agree. No name is compared, so a domain account and a
// local one match alike: on PE, a workgroup computer (:123), the logon E7 causes is a local
// user's, whose TargetDomainName is the computer's name and whose SID is the machine's
// S-1-5-21-... one. It prints one JSON line: the counts, the expected records with no row, the
// rows with no record, and the matched pairs whose logon type differs from the agent's mapping
// (mod.rs:226-232); with --split, the Event Log service's restart in milliseconds, each count
// before it and from it on. It reads two files and writes to standard output alone; it acts on
// no machine, so it has no lab guard, like lab-analyze.ts.
//
// Exit codes: 0 compared, 2 usage or an unreadable input.
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

/** Text of a file the lab wrote: UTF-8 with or without a BOM, or UTF-16 LE with one. */
export function decodeText(buffer) {
  if (buffer.length >= 2 && buffer[0] === 0xff && buffer[1] === 0xfe) {
    return buffer.subarray(2).toString("utf16le");
  }
  const text = buffer.toString("utf8");
  return text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
}

/** One JSON object per non-empty line. */
export function parseJsonLines(text) {
  return text
    .split(/\r?\n/)
    .filter((line) => line.trim() !== "")
    .map((line) => JSON.parse(line));
}

const TIME = /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?Z?$/;

/**
 * Nanoseconds since the epoch of a UTC time written by Windows (`2026-12-19T10:00:00.1234567Z`)
 * or by ClickHouse's toString of a DateTime64(9, 'UTC') (`2026-12-19 10:00:00.123456700`).
 */
export function timeToNanos(text) {
  const m = TIME.exec(String(text));
  if (m === null) throw new Error(`not a UTC time: ${text}`);
  const ms = Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]);
  const fraction = BigInt((m[7] ?? "").padEnd(9, "0"));
  return BigInt(ms) * 1_000_000n + fraction;
}

/** The agent's logon_type_id for a LogonType (mod.rs:226-232). */
export function logonTypeId(type) {
  if (type === 0) return 1;
  if (Number.isInteger(type) && ((type >= 2 && type <= 5) || (type >= 7 && type <= 13))) {
    return type;
  }
  return 99;
}

function recordKey(record) {
  const status = record.eventId === 4624 ? 1 : 2;
  return `${timeToNanos(record.systemTime)}|${record.targetUserSid}|${status}`;
}

function rowKey(row) {
  return `${timeToNanos(row.time)}|${row.user_uid}|${Number(row.status_id)}`;
}

function counter() {
  return { all: 0, before: 0, after: 0 };
}

function count(c, nanos, splitNanos) {
  c.all += 1;
  if (splitNanos === null) return;
  if (nanos < splitNanos) c.before += 1;
  else c.after += 1;
}

/**
 * The comparison of one window. `records` are the endpoint's lines, `rows` the server's, `splitMs`
 * the restart in milliseconds or null.
 */
export function compareLogons(records, rows, splitMs = null) {
  const splitNanos = splitMs === null ? null : BigInt(splitMs) * 1_000_000n;
  const result = {
    records: 0,
    recordErrors: 0,
    unusable: 0,
    excluded: 0,
    expected: counter(),
    rows: counter(),
    matched: counter(),
    missing: counter(),
    unexpected: counter(),
    duplicateRows: 0,
    typeMismatches: [],
    missingRecords: [],
    unexpectedRows: [],
  };
  const byKey = new Map();
  for (const row of rows) {
    const key = rowKey(row);
    count(result.rows, timeToNanos(row.time), splitNanos);
    if (byKey.has(key)) {
      result.duplicateRows += 1;
      continue;
    }
    byKey.set(key, { row, used: false });
  }
  for (const record of records) {
    if (record.error !== null && record.error !== undefined) {
      result.recordErrors += 1;
      continue;
    }
    result.records += 1;
    if (record.unusable) {
      result.unusable += 1;
      continue;
    }
    if (record.excluded) {
      result.excluded += 1;
      continue;
    }
    const nanos = timeToNanos(record.systemTime);
    count(result.expected, nanos, splitNanos);
    const entry = byKey.get(recordKey(record));
    if (entry === undefined) {
      count(result.missing, nanos, splitNanos);
      result.missingRecords.push(record);
      continue;
    }
    entry.used = true;
    count(result.matched, nanos, splitNanos);
    const expectedType = logonTypeId(record.logonType);
    if (Number(entry.row.logon_type_id) !== expectedType) {
      result.typeMismatches.push({ record, row: entry.row, expectedType });
    }
  }
  for (const { row, used } of byKey.values()) {
    if (used) continue;
    count(result.unexpected, timeToNanos(row.time), splitNanos);
    result.unexpectedRows.push(row);
  }
  return result;
}

function usage(message) {
  process.stderr.write(`compare-logons.mjs: ${message}\n`);
  process.stderr.write(
    "usage: node compare-logons.mjs --endpoint <logon-records.jsonl> --server <logons.jsonl> [--split <ms>]\n",
  );
  process.exit(2);
}

function main(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i += 2) {
    const name = argv[i];
    const value = argv[i + 1];
    if (!["--endpoint", "--server", "--split"].includes(name) || value === undefined) {
      usage(`unexpected argument ${name}`);
    }
    args[name.slice(2)] = value;
  }
  if (!args.endpoint || !args.server) usage("--endpoint and --server are required");
  if (args.split !== undefined && !/^[0-9]{13}$/.test(args.split)) {
    usage("--split is milliseconds since the epoch");
  }
  let records;
  let rows;
  try {
    records = parseJsonLines(decodeText(readFileSync(args.endpoint)));
    rows = parseJsonLines(decodeText(readFileSync(args.server)));
  } catch (error) {
    usage(`unreadable input: ${error.message}`);
  }
  const result = compareLogons(records, rows, args.split === undefined ? null : Number(args.split));
  process.stdout.write(`${JSON.stringify({ event: "compare_logons", ...result })}\n`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.argv.slice(2));
}
