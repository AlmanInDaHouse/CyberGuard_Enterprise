// SPEC-021 §Operational §6, cmdline_ac_020: what restore.sh does between RESTORE DATABASE and the
// start of the services, and what it says when that fails. `docker`, `gpg` and `sleep` are
// stand-ins on the PATH that write down each call and answer as a test says, so that a slow
// mutation, a failed one and each command that fails are read here without a stack. The same
// steps against ClickHouse are stack.test.mjs's.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { delimiter, join } from "node:path";
import { test } from "node:test";
import { REPO, copyBundle, run } from "./lib.mjs";

const runbook = readFileSync(join(REPO, "docs/operations/backup-and-restore.md"), "utf8").replaceAll("\r", "");
const HAS_SH = spawnSync("sh", ["-c", "exit 0"]).status === 0;

const DOCKER = `#!/bin/sh
args=$(printf '%s' "$*" | tr -s '\\n ' '  ')
printf '%s\\n' "$args" >> "$STUB/calls"
if [ -f "$STUB/fail" ]; then
  while IFS= read -r pattern; do
    case "$args" in *"$pattern"*) exit 1 ;; esac
  done < "$STUB/fail"
fi
case "$args" in
  *"FROM system.mutations"*)
    reads=$(cat "$STUB/reads" 2>/dev/null || echo 0)
    reads=$((reads + 1))
    echo "$reads" > "$STUB/reads"
    [ "$reads" -le "$(wc -l < "$STUB/mutations")" ] || reads=$(wc -l < "$STUB/mutations")
    sed -n "\${reads}p" "$STUB/mutations"
    ;;
  *"FROM pg_tables"*) cat "$STUB/tables" 2>/dev/null || echo 0 ;;
  *"FROM system.tables"*) echo 0 ;;
  *pg_restore* | *"cat > /backups/"*) cat > /dev/null ;;
esac
`;
const GPG = "#!/bin/sh\necho decrypted\n";
const SLEEP = '#!/bin/sh\necho "sleep $*" >> "$STUB/calls"\n';

/** What `system.mutations` answers, one read a line: the mutations not done, their parts left,
 *  and the one that fails. */
const DONE = "0\t0\t";
const SLOW = "2\t40\t";
const FAILING = "1\t3\tcges_quarantine (ClickHouse error 6, CANNOT_PARSE_TEXT)";

/** restore.sh in a copy of the bundle: its status, its own lines, and docker's calls. */
function restore({ mutations = [DONE], fail = [], tables = 0 } = {}) {
  const dir = copyBundle();
  const stub = join(dir, "stub");
  mkdirSync(stub);
  for (const [name, text] of [["docker", DOCKER], ["gpg", GPG], ["sleep", SLEEP]]) {
    writeFileSync(join(stub, name), text);
    chmodSync(join(stub, name), 0o755);
  }
  writeFileSync(join(stub, "mutations"), mutations.map((line) => `${line}\n`).join(""));
  if (tables > 0) writeFileSync(join(stub, "tables"), `${tables}\n`);
  if (fail.length > 0) writeFileSync(join(stub, "fail"), fail.map((line) => `${line}\n`).join(""));
  writeFileSync(join(dir, ".env"), "CG_BACKUP_PASSPHRASE=stand-in\n");
  for (const file of ["pg.gpg", "ch.gpg"]) writeFileSync(join(dir, file), "encrypted");
  const r = run("sh", ["restore.sh", "pg.gpg", "ch.gpg"], {
    cwd: dir,
    env: { ...process.env, PATH: `${stub}${delimiter}${process.env.PATH}`, STUB: stub.replaceAll("\\", "/") },
    timeout: 120_000,
  });
  const calls = existsSync(join(stub, "calls")) ? readFileSync(join(stub, "calls"), "utf8").trimEnd().split("\n") : [];
  return { status: r.status, output: `${r.stdout}${r.stderr}`, lines: r.stdout.trimEnd().split("\n"), calls };
}

/** Where the first call that holds `text` is; -1 when none does. */
const at = (calls, text) => calls.findIndex((call) => call.includes(text));
/** The calls that start the stack: all of it, then the wait for the product alone, so that nothing
 *  of the AI's decides whether the stack started (SPEC-039 F5). */
const START = "compose up -d";
const WAIT = "compose up -d --wait --no-deps ingest api dashboard proxy";
const started = (calls) => calls.includes(START) || calls.includes(WAIT);

/** The lines of a documented message as a pattern: `<…>` is what the run fills. */
function pattern(line) {
  const escaped = line.split(/<[^>]+>/).map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  return new RegExp(`^${escaped.join(".+")}$`);
}

/** The refusals' table of backup-and-restore.md: each line of restore.sh, with its remedy. */
function refusals() {
  const table = runbook.slice(runbook.indexOf("### What `restore.sh` refuses"));
  return [...table.matchAll(/^\| `(restore\.sh: [^`]+)` \| (.+) \|$/gm)].map(([, line, remedy]) => ({ line, remedy }));
}

const documented = (line) => refusals().filter((row) => pattern(row.line).test(line));

test("cmdline_ac_020: the one-shots, then both tables' time-to-live, then the start, and the lines the runbook gives", { skip: !HAS_SH && "needs sh" }, () => {
  const r = restore({ mutations: [SLOW, DONE] });
  assert.equal(r.status, 0, r.output);
  const order = [
    "compose stop dashboard api ingest ai ai-out",
    "pg_restore",
    "RESTORE DATABASE cyberguard FROM Disk('backups'",
    "clickhouse rm -f /backups/restore-",
    "compose up --no-deps --force-recreate --exit-code-from ingest-migrate ingest-migrate",
    "compose up --no-deps --force-recreate --exit-code-from api-migrate api-migrate",
    "compose up --no-deps --force-recreate --exit-code-from ai-migrate ai-migrate",
    "ALTER TABLE cyberguard.cges_events MATERIALIZE TTL",
    "ALTER TABLE cyberguard.cges_quarantine MATERIALIZE TTL",
    "FROM system.mutations",
  ].map((text) => at(r.calls, text));
  assert.ok(order.every((i) => i >= 0), JSON.stringify(order));
  assert.deepEqual([...order].sort((a, b) => a - b), order, r.calls.join("\n"));
  // The services start after the last read of the mutations, which found both done.
  const lastRead = r.calls.findLastIndex((call) => call.includes("FROM system.mutations"));
  assert.equal(r.calls.filter((call) => call.includes("FROM system.mutations")).length, 2);
  assert.equal(r.calls.indexOf(START), r.calls.lastIndexOf(START), "one start");
  assert.ok(r.calls.indexOf(START) > lastRead, r.calls.join("\n"));
  assert.equal(r.calls.indexOf(WAIT), r.calls.indexOf(START) + 1, "then the wait");
  // The runbook's block of the script's own lines, `<…>` filled.
  const block = /Its own lines, besides those of `docker compose`, are:\n\n```text\n([\s\S]*?)```/.exec(runbook);
  assert.ok(block, "the runbook's lines");
  const expected = block[1].trimEnd().split("\n");
  assert.equal(r.lines.length, expected.length, r.lines.join("\n"));
  expected.forEach((line, i) => assert.match(r.lines[i], pattern(line)));
});

// SPEC-039 §Operational §12: the AI's schema counts too.
test("deploy_ac_012: a table in ingest, api or ai is a server that is not empty: nothing is stopped or restored", { skip: !HAS_SH && "needs sh" }, () => {
  const r = restore({ tables: 3 });
  assert.equal(r.status, 1, r.output);
  const last = r.lines.at(-1);
  assert.equal(last, "restore.sh: Postgres is not empty (3 tables in ingest, api and ai): restore into a new stack");
  assert.equal(documented(last).length, 1, last);
  const counted = r.calls.filter((call) => call.includes("FROM pg_tables"));
  assert.equal(counted.length, 1);
  assert.match(counted[0], /schemaname IN \('ingest', 'api', 'ai'\)/);
  for (const text of ["compose stop", "pg_restore", "RESTORE DATABASE"]) assert.equal(at(r.calls, text), -1, text);
  assert.equal(started(r.calls), false);
});

test("cmdline_ac_020: a slow mutation is waited for, however long, with its progress on the output", { skip: !HAS_SH && "needs sh" }, () => {
  const r = restore({ mutations: [...Array(60).fill(SLOW), "1\t7\t", DONE] });
  assert.equal(r.status, 0, r.output);
  assert.ok(started(r.calls));
  const progress = r.lines.filter((line) => /parts left/.test(line));
  // About one a minute, at a read every five seconds.
  assert.equal(progress.length, 6, progress.join("\n"));
  assert.equal(r.calls.filter((call) => call === "sleep 5").length, 61);
  assert.match(progress[0], /^restore\.sh: the retention: parts left to rewrite: 40$/);
});

test("cmdline_ac_020: a mutation that fails and then ends well is no failure", { skip: !HAS_SH && "needs sh" }, () => {
  const r = restore({ mutations: [SLOW, FAILING, FAILING, SLOW, DONE] });
  assert.equal(r.status, 0, r.output);
  assert.equal(r.calls.filter((call) => call.includes("FROM system.mutations")).length, 5, "every read, to the last");
  assert.ok(started(r.calls));
});

test("cmdline_ac_020: a mutation that keeps failing ends the run with its message, and no service starts", { skip: !HAS_SH && "needs sh" }, () => {
  const r = restore({ mutations: [SLOW, FAILING] });
  assert.equal(r.status, 1, r.output);
  assert.equal(
    r.lines.at(-1),
    "restore.sh: the retention failed on cges_quarantine (ClickHouse error 6, CANNOT_PARSE_TEXT); do not start this stack: discard its volumes and restore again",
  );
  assert.equal(started(r.calls), false, r.calls.join("\n"));
});

test("cmdline_ac_020: whatever fails between the restore and the start, no service starts, and the runbook has the line", { skip: !HAS_SH && "needs sh" }, () => {
  for (const [fail, message] of [
    ["--exit-code-from ingest-migrate", /ingest-migrate failed; /],
    ["--exit-code-from api-migrate", /api-migrate failed; /],
    ["cges_events MATERIALIZE TTL", /the retention of cges_events could not be applied; /],
    ["cges_quarantine MATERIALIZE TTL", /the retention of cges_quarantine could not be applied; /],
    ["FROM system.mutations", /system\.mutations could not be read; /],
  ]) {
    const r = restore({ fail: [fail] });
    assert.equal(r.status, 1, `${fail}: ${r.output}`);
    const last = r.lines.at(-1);
    assert.match(last, message);
    assert.ok(last.endsWith("; do not start this stack: discard its volumes and restore again"), last);
    assert.equal(started(r.calls), false, `${fail}: ${r.calls.join("\n")}`);
    const rows = documented(last);
    assert.equal(rows.length, 1, `${rows.length} rows for: ${last}`);
    // What was restored can hold a value past its period: the remedy is new stores.
    assert.match(rows[0].remedy, /\(#starting-again-from-empty-stores\)/);
    assert.doesNotMatch(rows[0].remedy, /docker compose up/);
  }
  const failed = documented("restore.sh: the retention failed on cges_events (ClickHouse error 6, CANNOT_PARSE_TEXT); do not start this stack: discard its volumes and restore again");
  assert.equal(failed.length, 1);
  assert.match(failed[0].remedy, /\(#starting-again-from-empty-stores\)/);
});

// SPEC-039 F5: what the AI kept ends by ingest's calls too, so a failure of its one-shot does not
// hold the product's restore.
test("SPEC-039: ai-migrate's failure is said and stops nothing", { skip: !HAS_SH && "needs sh" }, () => {
  const r = restore({ fail: ["--exit-code-from ai-migrate"] });
  assert.equal(r.status, 0, r.output);
  const said = r.lines.filter((line) => line.includes("ai-migrate failed"));
  assert.equal(said.length, 1, r.output);
  assert.equal(documented(said[0]).length, 1, said[0]);
  assert.ok(at(r.calls, "cges_events MATERIALIZE TTL") >= 0);
  assert.ok(started(r.calls), r.calls.join("\n"));
});

test("cmdline_ac_020: an archive left on the backup disk is named at once, the retention applied before the run ends", { skip: !HAS_SH && "needs sh" }, () => {
  const r = restore({ fail: ["clickhouse rm -f /backups/"], mutations: [SLOW, DONE] });
  assert.equal(r.status, 1, r.output);
  const named = r.lines.findIndex((line) => /^restore\.sh: the archive could not be deleted from the backup disk: remove \/backups\/restore-\S+\.zip in the clickhouse container$/.test(line));
  assert.ok(named >= 0, r.output);
  assert.ok(named < r.lines.indexOf("restore.sh: the migrations"), r.output);
  // The remedy starts the stack, so both tables' time-to-live has been applied.
  assert.ok(at(r.calls, "cges_quarantine MATERIALIZE TTL") >= 0 && at(r.calls, "FROM system.mutations") >= 0);
  assert.equal(started(r.calls), false);
  for (const line of [r.lines[named], r.lines.at(-1)]) assert.equal(documented(line).length, 1, line);
});

test("SPEC-021 §Operational §6: the runbook gives a backup's two rules, with the 365 and the 730 days", () => {
  const keeping = runbook.slice(runbook.indexOf("\n## Keeping backups\n"), runbook.indexOf("\n## Restoring\n"));
  assert.match(keeping, /kept at most 365 days, whatever retention/);
  assert.match(keeping, /about 730 days after its arrival, and whoever holds the archive and its passphrase can read it/);
  assert.doesNotMatch(keeping, /brings back rows past their period, until ClickHouse's next time-to-live merge/);
});
