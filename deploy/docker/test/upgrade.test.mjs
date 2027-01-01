// SPEC-023's second Amendment 2026-10-26, #127: the upgrade keeps writers
// stopped through both migrations. Exercise the runbook, using the current
// images in two directories; this is not evidence for a future version pair.
import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { cpSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { buildPassedImage, makeStack, removeImage, stackOf, startVendor, until, writeKey } from "./ai-stack.mjs";
import {
  API_EXCLUDED_COLUMNS,
  COMMAND_LINE_PLACES,
  IS_ROOT,
  REPO,
  clickhouseAnswer,
  commandLineTold,
  copyBundle,
  enrolledAgent,
  freePort,
  makeDashboardTls,
  ok,
  SECRETS,
  readEnv,
  run,
  setEnv,
} from "./lib.mjs";

const document = readFileSync(join(REPO, "docs/operations/upgrade.md"), "utf8");
function command(id) {
  const match = new RegExp(`<!-- upgrade: ${id} -->\\r?\\n\\r?\\n\x60\x60\x60sh\\r?\\n([\\s\\S]*?)\x60\x60\x60`).exec(document);
  assert.ok(match, `upgrade block ${id}`);
  return match[1].replaceAll("\r", "");
}

const users = readFileSync(join(REPO, "deploy/docker/clickhouse/initdb/10-users.sh"), "utf8").replaceAll("\r", "");
/** The statements of `text`, each with its semicolon. */
const statementsOf = (text) => text.split(/(?<=;)\n/).filter(Boolean);
/** The statements 10-users.sh gives clickhouse-client. */
const [initialisation, aiInitialisation, linesInitialisation] = [...users.matchAll(/<<SQL\n([\s\S]*?)SQL\n/g)].map((m) => statementsOf(m[1]));
/** What every bundle before SPEC-021's gives the api's ClickHouse user, in place of the view and its user. */
const OLDER_API = `CREATE USER IF NOT EXISTS cg_api IDENTIFIED WITH sha256_hash BY '$api_hash' DEFAULT DATABASE cyberguard SETTINGS readonly = 2;
GRANT SELECT ON cyberguard.cges_events TO cg_api;
CREATE ROW POLICY IF NOT EXISTS cg_api_event_classes ON cyberguard.cges_events FOR SELECT USING class_uid IN (1007, 4001, 3002) TO cg_api;
CREATE SETTINGS PROFILE IF NOT EXISTS cg_api_limits SETTINGS max_execution_time = 300 MAX 300 TO cg_api;
`;
/** `text`, 10-users.sh, without the api's second view, which no bundle before SPEC-041's has. */
function withoutLines(text) {
  const older = text.replace(/^ {2}# The api's second view, [\s\S]*?^SQL\n/m, "");
  assert.notEqual(older, text);
  assert.doesNotMatch(older, /cg_api_line|process_command_lines/);
  return older;
}
/** `text`, a compose file, without the entries of the AI's: its three services with the comments above
 *  each, its two networks, and the waits for its one-shot. */
function composeWithoutAi(text) {
  const out = [];
  let comments = [];
  let dropped = -1;
  for (const line of text.split("\n")) {
    const indent = line.search(/\S/);
    if (dropped >= 0 && (indent > dropped || indent < 0)) continue;
    dropped = -1;
    // A comment goes or stays with the entry below it.
    if (/^\s+#/.test(line)) {
      comments.push(line);
      continue;
    }
    if (/^\s+ai(-out|-migrate|-link|-net)?:/.test(line)) dropped = indent;
    else out.push(...comments, line);
    comments = [];
  }
  return out.join("\n");
}

/** Writes over `dir`'s files what a bundle before SPEC-039's has: nothing of the AI. */
function withoutAi(dir) {
  const rewrite = (file, change) => {
    const text = change(readFileSync(join(dir, file), "utf8").replaceAll("\r", ""));
    assert.doesNotMatch(text, /cg_ai|_AI_|cyberguard_ai|SCHEMA ai/, file);
    writeFileSync(join(dir, file), text);
  };
  const dropLines = (text) => text.split("\n").filter((line) => !/cg_ai|_AI_|SCHEMA ai/.test(line)).join("\n");
  for (const file of [".env.example", "postgres/10-roles.sh"]) rewrite(file, dropLines);
  for (const file of ["docker-compose.yml", "docker-compose.override.yml"]) rewrite(file, (text) => dropLines(composeWithoutAi(text)));
  rmSync(join(dir, "ai-ca"), { recursive: true });
  rewrite("postgres/20-schemas.sql", (text) => dropLines(text.replaceAll(/,\s*cg_ai_owner(, cg_ai)?/g, "")));
  rewrite("setup.sh", (text) => text.replaceAll(/ ?\bCG_(PG|CH)_AI_[A-Z_]+/g, ""));
  rewrite("clickhouse/initdb/10-users.sh", (text) => dropLines(text.replace(/^  # The accounts of the AI's reader [\s\S]*?^SQL\n/m, "")));
}
/** What SPEC-042's part C gives the api's view (its §Data contracts §7). */
const LINUX_LOGON = ["logon_service", "logon_outcome", "logon_target_user"];
/** `text`, 10-users.sh, as the version before SPEC-042 has it: the AI's view has no platform, and the api's
 *  nothing of a Linux logon. */
function withoutPlatform(text) {
  const older = text.replaceAll(", platform\n", "\n").replace(", platform String\n", "\n")
    .replaceAll(`,\n  ${LINUX_LOGON.join(", ")}\n`, "\n").replace(`,\n  ${LINUX_LOGON.map((c) => `${c} String`).join(", ")}\n`, "\n");
  assert.doesNotMatch([...older.matchAll(/<<SQL\n([\s\S]*?)SQL\n/g)].map((m) => m[1]).join(""), /platform|logon_(service|outcome|target_user)/);
  return older;
}
const columnsOf = (list) => list.split(",").map((column) => column.trim());
/** The columns of cg_ai's view, as SPEC-039 §Data contracts §3 lists them, and SPEC-042's `platform` (its
 *  §Data contracts §6). Written here: no workflow runs on a change to a SPEC alone. */
const AI_COLUMNS = columnsOf(`org_id, agent_id, event_id, class_uid, activity_id, time, arrived_at, process_pid, process_uid,
  process_name, image_file_name, process_parent_pid, process_command_line, process_user_uid,
  process_cmd_line_redacted, process_cmd_line_possibly_truncated, process_kernel_record_unavailable,
  src_ip, src_port, dst_ip, dst_port, net_protocol, net_direction, user_uid, user_name, user_domain,
  logon_type_id, status_id, status_code, status_detail, auth_protocol, src_hostname, platform`);

const install = readFileSync(join(REPO, "docs/operations/install.md"), "utf8").replaceAll("\r", "");
const configuration = readFileSync(join(REPO, "docs/operations/configuration.md"), "utf8").replaceAll("\r", "");
// The agent's upgrade on an endpoint (SPEC-024 §Operational §4, the Amendment 2026-11-12
// (second), points 3, 4 and 9): its PowerShell blocks, in the document's order. They run on
// Windows alone (install_ac_016); these tests read what the contract asks of them.
const AGENT = ["directory", "copy", "setup", "setup-key", "log", "repair", "repair-key"];

/** The section under `heading`, up to the next heading of its level or a higher one. */
function section(text, heading) {
  const start = text.indexOf(`\n${heading}\n`);
  assert.ok(start >= 0, heading);
  const level = heading.match(/^#+/)[0].length;
  const rest = text.slice(start + heading.length + 2);
  const next = new RegExp(`^#{1,${level}} `, "m").exec(rest);
  return rest.slice(0, next ? next.index : undefined);
}

/** Every PowerShell fence of `text`, each marked `<!-- <prefix>: <id> -->`: id to text. */
function powershell(text, prefix) {
  const result = new Map();
  // A fence indented in a list item is a block too.
  for (const fence of text.matchAll(/^([ \t]*)```powershell\n([\s\S]*?)^\1```/gm)) {
    const id = new RegExp(`<!-- ${prefix}: ([a-z-]+) -->\\n\\n$`).exec(text.slice(0, fence.index))?.[1];
    assert.ok(id, `an unmarked PowerShell block at line ${text.slice(0, fence.index).split("\n").length}`);
    assert.ok(!result.has(id), `duplicate block ${id}`);
    result.set(id, fence[2]);
  }
  return result;
}

/** install.md's endpoint block `id`. */
function installBlock(id) {
  const match = new RegExp(`<!-- deploy_ac_021: endpoint-${id} -->\\n\\n\x60\x60\x60powershell\\n([\\s\\S]*?)^\x60\x60\x60`, "m").exec(install);
  assert.ok(match, `install.md's endpoint-${id}`);
  return match[1];
}

/** The codes of a result table's first column, "20 to 28, 31" expanded. */
function codes(cell) {
  return cell.split(", ").flatMap((part) => {
    const range = /^(\d+) to (\d+)$/.exec(part);
    if (!range) return [part];
    return Array.from({ length: Number(range[2]) - Number(range[1]) + 1 }, (_, i) => String(Number(range[1]) + i));
  });
}

test("SPEC-024: the agent's upgrade runs the newer setup as the installation does, without a bootstrap file", () => {
  const blocks = powershell(document, "upgrade");
  assert.deepEqual([...blocks.keys()], AGENT.map((id) => `endpoint-${id}`), "the agent's blocks, in order");
  const agent = section(document, "## Upgrading the agent on an endpoint");
  for (const [id, block] of blocks) {
    assert.ok(agent.includes(block), `${id} belongs to the agent's section`);
    // §Data contracts §3: no token on a command line; the setup creates %ProgramData%\CyberGuard.
    assert.doesNotMatch(block, /<token>|token=|CG_TOKEN|\$env:[A-Z_]+ *=/i, id);
    assert.doesNotMatch(block, /(New-Item|Copy-Item|Set-Content|Out-File|CreateDirectory)[^\n]*ProgramData/i, id);
  }
  // The installation's inputs' directory, checked again before a setup runs elevated from it:
  // its attributes, owner and DACL as install.md's block prints them at its creation.
  const check = blocks.get("endpoint-directory");
  const created = installBlock("directory");
  assert.equal(check.match(/^\$dir = '([^']+)'$/m)?.[1], created.match(/^\$dir = '([^']+)'$/m)[1], check);
  assert.ok(check.includes("$item = Get-Item -Force $dir\n") && created.includes("$item = Get-Item -Force $dir\n"), check);
  assert.ok(check.endsWith("'{0} {1}' -f $item.Attributes, $item.GetAccessControl().GetSecurityDescriptorSddlForm('Owner, Access')\n"), check);
  const sddl = created.match(/SetSecurityDescriptorSddlForm\('([^']+)'\)/)[1];
  assert.ok(install.includes(`It prints \`Directory ${sddl} 0\`.`), "install.md's directory block prints that form");
  assert.ok(agent.includes(`It prints \`Directory ${sddl}\`. Stop if it prints anything else`), "the check's expected output");
  // The newer setup, checked against its digest there.
  const copy = blocks.get("endpoint-copy");
  assert.ok(copy.includes(installBlock("checksum").trim()), copy);
  assert.doesNotMatch(copy, /server-ca\.pem|bootstrap|^\$dir =/m);
  assert.ok(agent.includes("It prints `True`. Stop if it prints `False`."), "the copy block's expected output");
  // A repair checks the directory and the installed version's setup, as the uninstallation checks it.
  const repair = section(document, "### A repair");
  assert.ok(repair.includes("(#the-newer-setup)") && repair.includes("(install.md#the-setup-to-uninstall-with)"), "the repair checks its directory and setup");
  // The installation's command, without CG_BOOTSTRAP (30 on an enrolled endpoint): quiet,
  // never restarting the computer (the Amendment 2026-11-09, item 2), Burn's log in the
  // inputs' directory, outside %ProgramData%\CyberGuard (the Amendment 2026-11-15, point 7).
  const setup = blocks.get("endpoint-setup");
  const installation = installBlock("setup").replace(', "CG_BOOTSTRAP=$dir\\bootstrap.toml"', "").replace("$dir\\setup-", "$dir\\upgrade-");
  assert.notEqual(installation, installBlock("setup"), "install.md's command carries CG_BOOTSTRAP");
  assert.equal(setup, installation);
  // A repair is the same command with -repair (point 9), never with a purge or a bootstrap file.
  assert.equal(blocks.get("endpoint-repair"), setup.replace("$dir\\upgrade-", "$dir\\repair-").replace("-ArgumentList '-quiet'", "-ArgumentList '-repair', '-quiet'"));
  for (const block of [setup, blocks.get("endpoint-repair")]) {
    assert.doesNotMatch(block, /CG_BOOTSTRAP|CG_PURGE|-uninstall|unsafeuninstall|-passive|CG_MIGRATE|CG_TRUST/);
  }
  // Either with the server's command key is the same command, the variable last (SPEC-024's second
  // Amendment 2026-12-25, point 1); without it the endpoint keeps the key it has.
  const keyed = (block) => block.replace(" -Wait -PassThru", ", 'CG_COMMAND_KEY=<command key>' -Wait -PassThru");
  assert.equal(blocks.get("endpoint-setup-key"), keyed(setup));
  assert.equal(blocks.get("endpoint-repair-key"), keyed(blocks.get("endpoint-repair")));
  // Burn's log on an upgrade: the installation's lines, and the restore's (the third Amendment
  // 2026-11-12, point 1: "Applied rollback package", or "Applied non-vital package" when it fails).
  const log = blocks.get("endpoint-log");
  for (const pattern of ["'Applied execute package'", "'Apply complete'", "'Exit code'"]) {
    assert.ok(installBlock("log").includes(pattern) && log.includes(pattern), pattern);
  }
  assert.ok(log.includes("'Applied rollback package'") && log.includes("'Applied non-vital package'"), log);
  assert.match(log, /^Select-String -Path \$log -Pattern /);
});

test("SPEC-024 install_ac_021: an endpoint of an earlier release takes the command key with its upgrade, the server first", () => {
  const text = document.replaceAll("\r", "");
  const key = section(text, "### The server's command key with the upgrade");
  const steps = ["[Upgrading to a newer release](#upgrading-to-a-newer-release)", "(install.md#record-the-command-key)", "<!-- upgrade: endpoint-setup-key -->", "(install.md#check-that-the-agent-reports)"];
  const at = steps.map((step) => key.indexOf(step));
  assert.ok(at.every((i) => i >= 0), JSON.stringify(at));
  assert.deepEqual([...at].sort((a, b) => a - b), at, "the server, its key, the endpoint, the check");
  // Point 3: Configure passes the key, when one was given, as the service's start argument.
  assert.match(section(text, "### Run the newer setup"), /^5\. `Configure` [^\n]*starts the service, with the command key when one was given/m);
  // Point 6: no route of the upgrade ends an isolation.
  assert.match(section(text, "### Run the newer setup"), /An isolated endpoint stays isolated/);
});

test("SPEC-024: the upgrade's result lists every code an upgrade ends with, as install.md's table writes it", () => {
  const table = section(document, "### The upgrade's result");
  const rows = [...table.matchAll(/^\| ([-\d][^|]*?) \|/gm)].map((m) => m[1]);
  const listed = rows.flatMap(codes);
  assert.equal(new Set(listed).size, listed.length, "each code once");
  // cg-setup's codes but the purge's, which only an uninstallation ends with, and the custody
  // verb's, which the setup never exits with (SPEC-024 Amendment 2026-11-19, *Effect*); and Burn's.
  const setup = [...readFileSync(join(REPO, "agent/cg-setup/src/codes.rs"), "utf8").matchAll(/^pub const ([A-Z_]+): u8 = (\d+);/gm)];
  assert.ok(setup.some(([, name]) => name === "DOWNGRADE") && setup.some(([, name]) => name === "ALREADY_CONFIGURED"), "cg-setup's codes are read");
  const expected = [...setup.filter(([, name]) => !name.startsWith("PURGE_") && !name.startsWith("CUSTODY_")).map(([, , code]) => code), "0", "3010", "3017", "1602", "1638", "1603", "-2146889721"];
  assert.deepEqual([...listed].sort(), [...new Set(expected)].sort());
  // Each is a code of install.md's table, which gives its hexadecimal value and cause.
  const installed = section(install, "#### The setup's result");
  for (const code of listed) {
    assert.match(installed, new RegExp(`^\\| ${code.replace("-", "\\-")}[ ,|]`, "m"), code);
  }
  // What has not been read stays marked (the Amendment 2026-11-12 (second), points 3 and 4).
  // The marks are read in the column of the endpoint's state.
  const after = (code) => table.split("\n").find((line) => line.startsWith(`| ${code} |`)).split(" | ")[1];
  for (const code of ["29", "20 to 27, 31", "28", "40 to 43", "45", "1602"]) {
    assert.match(after(code), /not been read|not read/, code);
  }
  for (const code of ["0", "1638", "30", "1603", "44"]) {
    assert.match(after(code), /\(read\)/, code);
  }
});

test("SPEC-024: upgrade.md teaches no console route; install.md names the re-enrollment of an enrolled endpoint (M6)", () => {
  // The service's identity is SYSTEM's alone, in identity\ (the Amendment 2026-11-04); files
  // directly in the data root are a console installation the setup refuses (28), a development
  // layout the product neither adopts nor migrates (the Amendment 2026-11-20, point 1).
  assert.doesNotMatch(document, /cert\.pem|key\.dat|identity\.json|enrollment\.(cert|key)_path|run by hand until|^```toml/m);
  assert.doesNotMatch(document, /(Remove-Item|Copy-Item)[^\n]*ProgramData/i);
  const agents = section(document, "### Agents");
  assert.match(agents, /the product neither adopts nor migrates it: it is a development layout, and its host is formatted, not migrated, before the agent is installed on it with the setup and a new token/);
  assert.ok(agents.includes("(install.md#repair-with-the-custody-verb-and-no-removal-by-hand)"), "no removal by hand");
  assert.doesNotMatch(agents, /migration|not in these runbooks yet|until that procedure/);
  // SPEC-023 §Operational §6, as its upgrade document must say it.
  assert.ok(document.includes("`server.url must use https when [enrollment] is set`"));
  // M6 (Manuel, 2026-11-17): an enrolled endpoint enrolls again by the purge and a new token, the
  // old agent left on the server (R5; SPEC-024 Amendment 2026-11-15, point 8).
  assert.ok(install.includes("To enroll an enrolled endpoint again, as when its certificate has expired (code 7) or its server is a new installation with another CA, purge it ([Remove the agent from an endpoint](#remove-the-agent-from-an-endpoint)) and run the setup again with a new token, and the server's current anchor and fingerprints, in a new bootstrap file or the wizard: the endpoint then enrolls a new agent."));
  // SPEC-025: the old agent stays accepted until it is revoked, which nothing in the purge does.
  assert.ok(install.includes("The purge revokes nothing: the old agent stays on the server that enrolled it, which removes no agent, and stays accepted there until it is revoked ([agent-identity.md](agent-identity.md#revoking-an-agent))"));
  assert.ok(install.includes("The purge followed by an enrollment with a new token has not been run, in CI or on an endpoint."));
  assert.ok(install.includes("for a copy of its key that a backup or a shadow copy kept (R5, and the copies of the key outside the product's custody that the [threat model](../security/threat-model.md) accepts);"));
  // SPEC-024 Amendment 2026-12-03, G and J: that directory is aside's.
  assert.ok(install.includes("Between the purge and the new setup an ordinary user can create `C:\\ProgramData\\CyberGuard` first, and the setup then refuses it (27 or 28), which the custody verb's `aside` repairs ([Repair with the custody verb, and no removal by hand](#repair-with-the-custody-verb-and-no-removal-by-hand))."));
  assert.doesNotMatch(install, /Re-enrolling an enrolled endpoint is not in this document/);
});

test("SPEC-024 Amendment 2026-11-20: upgrade.md, configuration.md and data-protection.md offer no migration of a console installation", () => {
  const protection = readFileSync(join(REPO, "docs/operations/data-protection.md"), "utf8").replaceAll("\r", "");
  // The server's migration one-shots (ingest-migrate, api-migrate) are not the agent's migration.
  for (const [name, text] of [["upgrade.md", document.replaceAll("\r", "")], ["configuration.md", configuration], ["data-protection.md", protection]]) {
    assert.doesNotMatch(text, /SPEC-024's migration|Amendment 2026-11-05|migration of an agent installed by hand|console installation's migration|migrated from a console installation|migration's record|procedure the runbooks do not give|until that procedure/, name);
  }
  assert.doesNotMatch(section(document, "## A deployment built before SPEC-023"), /do not give yet|not in these runbooks yet/);
  // Point 3: the upgrade's 28 is what the product does not support, with no removal by hand.
  const row28 = section(document, "### The upgrade's result").split("\n").find((line) => line.startsWith("| 28 |"));
  assert.ok(row28, "the upgrade's 28 has a row of its own");
  assert.match(row28, /neither adopts nor migrates/);
  assert.ok(row28.includes("(install.md#repair-with-the-custody-verb-and-no-removal-by-hand)"), row28);
});

test("#165: the agent's keys change by a rewrite of agent.toml in place, never by its replacement", () => {
  const blocks = powershell(section(configuration, "### Change a key on an endpoint"), "configuration");
  assert.deepEqual([...blocks.keys()], ["agent-directory", "agent-copy", "agent-write", "agent-cleanup"]);
  // The copy may hold the token: the inputs' directory is checked first, as the upgrade checks it.
  assert.equal(blocks.get("agent-directory"), powershell(document, "upgrade").get("endpoint-directory"));
  assert.equal(blocks.get("agent-directory").match(/^\$dir = '([^']+)'$/m)?.[1], installBlock("directory").match(/^\$dir = '([^']+)'$/m)[1]);
  // The service is stopped before the copy, and the copy's hash kept for the write-back's guard.
  assert.equal(blocks.get("agent-copy"), '$config = "$env:ProgramData\\CyberGuard\\agent\\agent.toml"\nStop-Service CyberGuardAgent\nCopy-Item $config "$dir\\agent.toml.edit"\n$before = (Get-FileHash "$dir\\agent.toml.edit").Hash\n');
  // The one write into %ProgramData%: into the existing file, which keeps its owner and DACL, only
  // while the service is stopped and agent.toml unchanged since the copy (no start meanwhile
  // enrolled and rewrote it), and the service started only after a write that did not fail.
  assert.equal(blocks.get("agent-write"), 'if ($before -and (Get-Service CyberGuardAgent).Status -eq \'Stopped\' -and (Get-FileHash $config).Hash -eq $before) { try { [System.IO.File]::WriteAllText($config, [System.IO.File]::ReadAllText("$dir\\agent.toml.edit")); \'written\'; Start-Service CyberGuardAgent } catch { "not written: $_" } } else { \'not written: the service is not stopped, or agent.toml changed since the copy\' }\nsc.exe query CyberGuardAgent\n');
  assert.equal(blocks.get("agent-cleanup"), 'Remove-Item "$dir\\agent.toml.edit"\n');
  for (const [id, block] of blocks) {
    assert.doesNotMatch(block, /(\bMove-Item|Set-Content|Out-File|\bNew-Item|(Remove-Item|Copy-Item)[^\n]*(ProgramData|\$config\s*$))/im, id);
  }
});

test("upgrade: every PowerShell block of upgrade.md is classified, including newly added ones", () => {
  assert.throws(() => powershell(`${document}\n\x60\x60\x60powershell\nWrite-Output unhandled\n\x60\x60\x60\n`, "upgrade"), /an unmarked PowerShell block/);
});

test("cmdline_ac_013: the upgrade's step takes the table from the api's user and gives it the view a new installation has", () => {
  const sql = /<<'SQL'\n([\s\S]*)SQL\n$/.exec(command("clickhouse-api-columns"));
  assert.ok(sql, "the step's statements");
  const step = statementsOf(sql[1]);
  const limits = "SETTINGS max_execution_time = 300 MAX 300";
  // Four statements change what an older bundle made. Every other one is a new installation's.
  assert.deepEqual(step.filter((statement) => !initialisation.includes(statement)), [
    "REVOKE SELECT ON cyberguard.cges_events FROM cg_api;",
    "ALTER ROW POLICY cg_api_event_classes ON cyberguard.cges_events TO cg_api_view;",
    "ALTER USER cg_api DEFAULT DATABASE cyberguard_api;",
    `ALTER SETTINGS PROFILE cg_api_limits ${limits};`,
  ]);
  // What the step leaves out of a new installation's, ingest's user aside, is what those four give.
  assert.deepEqual(initialisation.filter((statement) => !step.includes(statement) && !/ cg_ingest\b/.test(statement)), [
    "CREATE ROW POLICY IF NOT EXISTS cg_api_event_classes ON cyberguard.cges_events FOR SELECT USING class_uid IN (1007, 4001, 3002) TO cg_api_view;",
    "CREATE USER IF NOT EXISTS cg_api IDENTIFIED WITH sha256_hash BY '$api_hash' DEFAULT DATABASE cyberguard_api SETTINGS readonly = 2;",
    `CREATE SETTINGS PROFILE IF NOT EXISTS cg_api_limits ${limits} TO cg_api;`,
  ]);

  // The view's columns, those it selects and those its user reads are the same, none excluded.
  assert.deepEqual(step.filter((statement) => statement.startsWith("GRANT ") && / TO cg_api;$/.test(statement)), ["GRANT SELECT ON cyberguard_api.cges_events TO cg_api;"]);
  const [granted] = step.flatMap((statement) => /^GRANT SELECT\(([^)]*)\) ON cyberguard\.cges_events TO cg_api_view;$/.exec(statement)?.[1] ?? []);
  const columns = columnsOf(granted);
  assert.equal(new Set(columns).size, columns.length, "each column once");
  for (const column of API_EXCLUDED_COLUMNS) assert.ok(!columns.includes(column), column);
  const view = step.map((statement) => /^CREATE VIEW IF NOT EXISTS cyberguard_api\.cges_events \(\n([\s\S]*)\n\) DEFINER = cg_api_view SQL SECURITY DEFINER AS SELECT\n([\s\S]*)\nFROM cyberguard\.cges_events;$/.exec(statement)).find(Boolean);
  assert.ok(view, "the view, of its user's rights");
  assert.deepEqual([...view[1].matchAll(/(?:^|, |,\n) *([a-z_]+) [A-Z]/g)].map((m) => m[1]), columns, "the columns it writes out");
  assert.deepEqual(columnsOf(view[2]), columns, "the columns it selects");
  // What the check prints: ClickHouse sorts the columns.
  assert.ok(document.replaceAll("\r", "").includes(`\nGRANT SELECT(${[...columns].sort().join(", ")}) ON cyberguard.cges_events TO cg_api_view\n`));
});

test("cmdview_ac_009: the step of the api's second view is what a new installation has, after the first view's and before the start", () => {
  const text = document.replaceAll("\r", "");
  const step = statementsOf(/<<'SQL'\n([\s\S]*)SQL\n$/.exec(command("clickhouse-api-lines"))[1]);
  assert.ok(step.length > 0);
  assert.deepEqual(step, linesInitialisation);
  // It has nothing of the first view's, which stays as it is, and nothing names the line there.
  assert.deepEqual(step.filter((s) => /cg_api_view\b|cyberguard_api\.cges_events/.test(s)), []);
  assert.deepEqual(initialisation.filter((s) => /process_command_line|cg_api_line/.test(s)), []);

  const steps = section(text, "### Steps a release adds");
  const order = ["clickhouse-api", "clickhouse-api-columns", "clickhouse-api-lines", "clickhouse-api-lines-check"].map((id) => steps.indexOf(`<!-- upgrade: ${id} -->`));
  assert.ok(order.every((at) => at > 0), JSON.stringify(order));
  assert.deepEqual([...order].sort((a, b) => a - b), order);
  assert.ok(steps.includes("with the stores up and the writers still stopped, and before [the start](#start-and-check-the-newer-release)"));

  // The columns of SPEC-041 §Data contracts §1, which the view writes out and selects; its user reads
  // the two it filters by besides. Written here: no workflow runs on a change to a SPEC alone.
  const columns = columnsOf(`org_id, agent_id, event_id, time, process_command_line, process_cmd_line_redacted,
    process_cmd_line_possibly_truncated, process_kernel_record_unavailable`);
  const [granted] = step.flatMap((s) => /^GRANT SELECT\(([^)]*)\) ON cyberguard\.cges_events TO cg_api_line_view;$/.exec(s)?.[1] ?? []);
  assert.deepEqual(columnsOf(granted).sort(), [...columns, "class_uid", "activity_id"].sort());
  const view = step.map((s) => /^CREATE VIEW IF NOT EXISTS cyberguard_api\.process_command_lines \(\n([\s\S]*)\n\) DEFINER = cg_api_line_view SQL SECURITY DEFINER AS SELECT\n([\s\S]*)\nFROM cyberguard\.cges_events WHERE class_uid = 1007 AND activity_id = 1;$/.exec(s)).find(Boolean);
  assert.ok(view, "the view, of its user's rights");
  assert.deepEqual([...view[1].matchAll(/(?:^|, |,\n) *([a-z_]+) [A-Z]/g)].map((m) => m[1]), columns, "the columns it writes out");
  assert.deepEqual(columnsOf(view[2]), columns, "the columns it selects");
  // What the check prints: ClickHouse sorts the columns.
  assert.ok(text.includes(`\nGRANT SELECT(${columnsOf(granted).sort().join(", ")}) ON cyberguard.cges_events TO cg_api_line_view\n`));
});

// SPEC-039 §Operational §12: ingest's migrations skip for good a grant to a role that is not there.
test("triage_ac_019: the step of the AI's accounts comes after the backup and before the migrations, and makes what a new installation has", () => {
  const text = document.replaceAll("\r", "");
  const migrations = section(text, "### Run the migrations with the writers stopped");
  const link = "(#the-accounts-of-the-schema-ai-before-the-migrations)";
  assert.ok(migrations.indexOf(link) >= 0 && migrations.indexOf(link) < migrations.indexOf("<!-- upgrade: migrate -->"), "named before the migrations' block");
  const step = section(text, "#### The accounts of the schema `ai`, before the migrations");
  for (const id of ["ai-postgres", "ai-clickhouse", "ai-check"]) assert.ok(step.includes(`<!-- upgrade: ${id} -->`), id);

  // Postgres: each statement of the initialisation that names the AI's roles or schema is in it.
  const sql = /<<'SQL'\n([\s\S]*)SQL\n$/.exec(command("ai-postgres"))?.[1];
  assert.ok(sql, "the step's statements");
  const read = (file) => readFileSync(join(REPO, "deploy/docker/postgres", file), "utf8").replaceAll("\r", "");
  for (const [, role, rights, secret] of read("10-roles.sh").matchAll(/^CREATE ROLE (cg_ai\w*) (.+) PASSWORD :'(\w+)';$/gm)) {
    assert.ok(sql.includes(`SELECT format('CREATE ROLE ${role} ${rights} PASSWORD %L', :'${secret}')\n  WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '${role}') \\gexec\n`), role);
  }
  assert.equal(sql.match(/\\gexec/g).length, 2);
  const locks = (from) => /GRANT EXECUTE ON FUNCTION\n([\s\S]*?)\nTO [^;]*cg_ai_owner;/.exec(from)?.[1];
  assert.ok(locks(sql));
  assert.equal(locks(sql), locks(read("20-schemas.sql")));

  // ClickHouse: the same statements, in the same order.
  const statements = statementsOf(/<<SQL\n([\s\S]*)SQL\nSTEP\n$/.exec(command("ai-clickhouse"))[1]);
  assert.ok(aiInitialisation.length > 0);
  assert.deepEqual(statements, aiInitialisation);

  // The two rights it says to give by hand are the ones of ingest's migration (the api's suite gives them so).
  const migration = readFileSync(join(REPO, "services/ingest/src/db/migrations/0017_ai_reader_rights.ts"), "utf8");
  const inMigration = [...migration.matchAll(/^ +(GRANT .+ TO cg_ai);$/gm)].map((m) => m[1].replace(" ON agents ", " ON ingest.agents "));
  assert.equal(inMigration.length, 2);
  assert.deepEqual([...step.matchAll(/`(GRANT [^`]+ TO cg_ai)`/g)].map((m) => m[1]), inMigration);
});

test("triage_ac_004: cg_ai's view has the columns of SPEC-039, and the statements of the api's are not its", () => {
  assert.equal(AI_COLUMNS.length, 33);
  const [granted] = aiInitialisation.flatMap((s) => /^GRANT SELECT\(([^)]*)\) ON cyberguard\.cges_events TO cg_ai_view;$/.exec(s)?.[1] ?? []);
  assert.deepEqual(columnsOf(granted), AI_COLUMNS);
  const view = aiInitialisation.map((s) => /^CREATE VIEW IF NOT EXISTS cyberguard_ai\.cges_events \(\n([\s\S]*)\n\) DEFINER = cg_ai_view SQL SECURITY DEFINER AS SELECT\n([\s\S]*)\nFROM cyberguard\.cges_events;$/.exec(s)).find(Boolean);
  assert.ok(view, "the view, of its user's rights");
  assert.deepEqual([...view[1].matchAll(/(?:^|, |,\n) *([a-z_]+) [A-Z]/g)].map((m) => m[1]), AI_COLUMNS, "the columns it writes out");
  assert.deepEqual(columnsOf(view[2]), AI_COLUMNS, "the columns it selects");
  assert.deepEqual(aiInitialisation.filter((s) => /cg_api|cyberguard_api|cg_ingest/.test(s)), []);
  assert.deepEqual(initialisation.filter((s) => /cg_ai|cyberguard_ai/.test(s)), []);
});

test("platform_ac_010: the step of the AI's view is the grant and the view of a new installation, after the accounts' step and before the start", () => {
  const text = document.replaceAll("\r", "");
  const step = statementsOf(/<<'SQL'\n([\s\S]*)SQL\n$/.exec(command("clickhouse-ai-platform"))[1]);
  const view = aiInitialisation.find((s) => s.startsWith("CREATE VIEW IF NOT EXISTS cyberguard_ai.cges_events "));
  assert.deepEqual(step, [
    "GRANT SELECT(platform) ON cyberguard.cges_events TO cg_ai_view;",
    view.replace("CREATE VIEW IF NOT EXISTS", "CREATE OR REPLACE VIEW"),
  ]);
  const steps = section(text, "### Steps a release adds");
  const order = ["ai-clickhouse", "clickhouse-api-lines", "clickhouse-ai-platform", "clickhouse-ai-platform-check"].map((id) => steps.indexOf(`<!-- upgrade: ${id} -->`));
  assert.ok(order.every((at) => at > 0), JSON.stringify(order));
  assert.deepEqual([...order].sort((a, b) => a - b), order);
  // What its check prints, and the accounts' step's: ClickHouse sorts the columns.
  const granted = `\nGRANT SELECT(${[...AI_COLUMNS].sort().join(", ")}) ON cyberguard.cges_events TO cg_ai_view\n`;
  assert.equal(text.split(granted).length, 3);
  // The line it says that the reader ends with is the reader's own.
  const line = /throw new MissingRightError\(\s*`(the view [^`]+)`/.exec(readFileSync(join(REPO, "services/ai/src/reader/rights.ts"), "utf8"))[1];
  assert.ok(section(steps, "#### The AI's reader reads the platform of an event").includes(`\`cg-ai: fatal: ${line.replace("${code}", "47")}\``), line);
});

test("platform_ac_010: the step of the api's view is the grant and the view of a new installation, after the view's own and before the start", () => {
  const text = document.replaceAll("\r", "");
  const step = statementsOf(/<<'SQL'\n([\s\S]*)SQL\n$/.exec(command("clickhouse-api-linux-logons"))[1]);
  const view = initialisation.find((s) => s.startsWith("CREATE VIEW IF NOT EXISTS cyberguard_api.cges_events "));
  assert.deepEqual(step, [
    `GRANT SELECT(${LINUX_LOGON.join(", ")}) ON cyberguard.cges_events TO cg_api_view;`,
    view.replace("CREATE VIEW IF NOT EXISTS", "CREATE OR REPLACE VIEW"),
  ]);
  const steps = section(text, "### Steps a release adds");
  const order = ["clickhouse-api-columns", "clickhouse-api-lines", "clickhouse-api-linux-logons", "clickhouse-api-linux-logons-check"].map((id) => steps.indexOf(`<!-- upgrade: ${id} -->`));
  assert.ok(order.every((at) => at > 0), JSON.stringify(order));
  assert.deepEqual([...order].sort((a, b) => a - b), order);
  // What its check prints, and the view's own step's: ClickHouse sorts the columns.
  const columns = columnsOf(/^GRANT SELECT\(([^)]*)\) ON cyberguard\.cges_events TO cg_api_view;$/m.exec(initialisation.join("\n"))[1]);
  assert.deepEqual(columns.slice(-3), LINUX_LOGON);
  const granted = `\nGRANT SELECT(${[...columns].sort().join(", ")}) ON cyberguard.cges_events TO cg_api_view\n`;
  assert.equal(text.split(granted).length, 3);
});

test("triage_ac_019: the older bundle of the test below has nothing of the AI, and the runbook's order is the one it runs", () => {
  const dir = copyBundle();
  renameSync(join(dir, "docker-compose.test.yml"), join(dir, "docker-compose.override.yml"));
  withoutAi(dir);
  assert.equal(run("sh", ["-c", "cp .env.example .env"], { cwd: dir }).status, 0);
  const env = Object.fromEntries(Object.entries(process.env).filter(([name]) => !/^(COMPOSE|CG)_/.test(name)));
  const filled = { ...env, ...Object.fromEntries(SECRETS.map((name) => [name, "a".repeat(64)])), CG_DASHBOARD_HOSTNAME: "a", CG_AGENT_SERVER_NAMES: "a" };
  const config = JSON.parse(ok("docker", ["compose", "--profile", "ai", "config", "--format", "json"], { cwd: dir, env: filled }));
  assert.deepEqual(Object.keys(config.services).sort(), ["api", "api-migrate", "clickhouse", "dashboard", "ingest", "ingest-migrate", "postgres", "proxy", "redis"]);
  assert.deepEqual(Object.keys(config.networks).sort(), ["agents", "app", "data", "edge", "public"]);
  assert.deepEqual(Object.keys(config.services.ingest.depends_on).sort(), ["ingest-migrate", "redis"]);

  const text = document.replaceAll("\r", "");
  const order = ["stop", "backup", "migrate", "ai-migrate", "start", "ai-start"].map((id) => text.indexOf(`<!-- upgrade: ${id} -->`));
  assert.ok(order.every((at) => at > 0), JSON.stringify(order));
  assert.deepEqual([...order].sort((a, b) => a - b), order);
  assert.match(command("stop"), /^docker compose stop dashboard api ingest ai ai-out$/m);
});

test("upgrade: both migration commands finish before writers restart, and a failure stops the block (#127)", {
  skip: !(IS_ROOT && process.env.CG_TEST_STACK === "1") && "set CG_TEST_STACK=1 as POSIX root",
  timeout: 12 * 60_000,
}, async () => {
  const older = copyBundle();
  const newer = copyBundle();
  const project = `cgupgrade${randomBytes(4).toString("hex")}`;
  for (const dir of [older, newer]) {
    renameSync(join(dir, "docker-compose.test.yml"), join(dir, "docker-compose.override.yml"));
  }
  // The older bundle's api reads the table: no view, no user of a view, and the grant of the whole table.
  const olderUsers = withoutLines(users).replace(/^CREATE DATABASE IF NOT EXISTS cyberguard_api;\n[\s\S]*?(?=^CREATE ROW POLICY IF NOT EXISTS cg_every_row )/m, () => OLDER_API);
  // The api's statements are the first of the file; the AI's, after them, go below.
  assert.doesNotMatch(/<<SQL\n([\s\S]*?)\nSQL\n/.exec(olderUsers)[1], /cyberguard_api|cg_api_view/);
  writeFileSync(join(older, "clickhouse/initdb/10-users.sh"), olderUsers);
  const olderCompose = join(older, "docker-compose.yml");
  const composed = readFileSync(olderCompose, "utf8");
  assert.match(composed, /^ +API_CH_DB: cyberguard_api$/m);
  writeFileSync(olderCompose, composed.replace("API_CH_DB: cyberguard_api", "API_CH_DB: cyberguard"));
  withoutAi(older);
  assert.equal(run("sh", ["setup.sh"], { cwd: older }).status, 1);
  setEnv(older, {
    COMPOSE_PROJECT_NAME: project, CG_DASHBOARD_HOSTNAME: "upgrade.example.test",
    CG_AGENT_SERVER_NAMES: "localhost,127.0.0.1", CG_BIND_ADDRESS: "127.0.0.1",
    CG_HTTP_PORT: String(await freePort()), CG_HTTPS_PORT: String(await freePort()),
    CG_ENROLL_PORT: String(await freePort()), CG_HEARTBEAT_PORT: String(await freePort()),
  });
  makeDashboardTls(older, "upgrade.example.test");
  ok("sh", ["setup.sh"], { cwd: older });
  const compose = (dir, args) => ok("docker", ["compose", ...args], { cwd: dir });
  const states = () => {
    const rows = compose(newer, ["ps", "-a", "--format", "json"]).trim();
    return new Map((rows.startsWith("[") ? JSON.parse(rows) : rows.split("\n").map(JSON.parse)).map((r) => [r.Service, r]));
  };
  const startTime = (service) => {
    const id = compose(newer, ["ps", "-aq", service]);
    return ok("docker", ["inspect", "--format", "{{.State.StartedAt}}", id]);
  };
  let vendor;
  let passed;
  try {
    compose(older, ["up", "-d", "--wait"]);
    // The older release's ledger ends before the migration that gives cg_ai its rights in ingest.
    const psql = (dir, sql) => compose(dir, ["exec", "-T", "postgres", "psql", "-U", "postgres", "-d", "cyberguard", "-Atc", sql]);
    psql(older, "DELETE FROM ingest.kysely_migration WHERE name >= '0017'");
    assert.equal(psql(older, "SELECT count(*) FROM pg_roles WHERE rolname LIKE 'cg_ai%'"), "0");
    const anchor = compose(older, ["exec", "-T", "api", "node", "dist/cli/forensic-key.js"]);
    const ca = compose(older, ["exec", "-T", "ingest", "node", "dist/cli/export-ca.js"]);
    cpSync(join(older, ".env"), join(newer, ".env"));
    cpSync(join(older, "tls"), join(newer, "tls"), { recursive: true });
    ok("sh", ["setup.sh"], { cwd: newer });
    ok("sh", ["-eu", "-c", command("stop")], { cwd: newer });
    const writers = ["ingest", "api", "dashboard"];
    const stoppedAt = new Map(writers.map((s) => [s, startTime(s)]));
    const assertStopped = () => {
      const rows = states();
      for (const service of writers) {
        assert.equal(rows.get(service)?.State, "exited", service);
        // Each ends by itself on the stop, never killed when Docker's grace period runs out (137).
        assert.equal(rows.get(service)?.ExitCode, 0, service);
        assert.equal(startTime(service), stoppedAt.get(service), `${service} did not restart`);
      }
    };
    assertStopped();
    // SPEC-042 §Operational §6: the older release's events have none of its columns, so the accounts' step
    // below makes the AI's view with the platform before the migrations give it to the table.
    compose(newer, ["exec", "-T", "clickhouse", "clickhouse-client", "--user", "cg_admin", "--password", readEnv(newer).get("CG_CH_ADMIN_PASSWORD"), "-q",
      "ALTER TABLE cyberguard.cges_events DROP COLUMN platform, DROP COLUMN logon_service, DROP COLUMN logon_outcome, DROP COLUMN logon_target_user"]);
    ok("sh", ["-eu", "-c", command("backup")], { cwd: newer });
    const backups = readdirSync(join(newer, "backups"));
    assert.equal(backups.filter((f) => f.endsWith(".gpg")).length, 2);

    // SPEC-039 §Operational §12: the AI's accounts, before the migrations. Twice: the second changes
    // nothing. The passwords are the ones setup.sh has just made.
    for (let i = 0; i < 2; i++) {
      for (const id of ["ai-postgres", "ai-clickhouse"]) {
        assert.equal(ok("sh", ["-c", command(id)], { cwd: newer }), "", id);
      }
      const made = ok("sh", ["-eu", "-c", command("ai-check")], { cwd: newer });
      assert.ok(document.replaceAll("\r", "").includes(`\n${made}\n`), made);
    }
    assertStopped();

    // A real invalid configuration fails the first one-shot. The exact shell
    // block must not run api-migrate afterwards or restart either writer.
    const apiBefore = startTime("api-migrate");
    setEnv(newer, { CG_RETENTION_PROCESS_DAYS: "6" });
    const failed = run("sh", ["-c", command("migrate")], { cwd: newer });
    assert.notEqual(failed.status, 0);
    assert.match(failed.stdout + failed.stderr, /INGEST_RETENTION_PROCESS_DAYS/);
    assert.equal(startTime("api-migrate"), apiBefore);
    assertStopped();

    setEnv(newer, { CG_RETENTION_PROCESS_DAYS: "365" });
    const apiPassword = readEnv(newer).get("CG_PG_API_OWNER_PASSWORD");
    setEnv(newer, { CG_PG_API_OWNER_PASSWORD: "deliberately-wrong-upgrade-fixture" });
    const apiFailed = run("sh", ["-c", command("migrate")], { cwd: newer });
    assert.notEqual(apiFailed.status, 0);
    assert.match(apiFailed.stdout + apiFailed.stderr, /password authentication failed for user "cg_api_owner"/);
    assert.equal(states().get("ingest-migrate")?.ExitCode, 0);
    assert.notEqual(states().get("api-migrate")?.ExitCode, 0);
    assertStopped();
    setEnv(newer, { CG_PG_API_OWNER_PASSWORD: apiPassword });
    ok("sh", ["-c", command("migrate")], { cwd: newer });
    assertStopped();
    const migrated = states();
    // SPEC-039 §Operational §12: the AI's one-shot after the other two, with no key.
    ok("sh", ["-c", command("ai-migrate")], { cwd: newer });
    assert.equal(states().get("ai-migrate")?.ExitCode, 0);
    assertStopped();
    for (const service of ["ingest-migrate", "api-migrate"]) {
      assert.equal(migrated.get(service)?.State, "exited");
      assert.equal(migrated.get(service)?.ExitCode, 0);
    }
    assert.notEqual(startTime("api-migrate"), apiBefore);

    // triage_ac_019: the role was there, so ingest's migration gave it its two rights.
    const asAi = (sql) => run("docker", ["compose", "exec", "-T", "-e", `PGPASSWORD=${readEnv(newer).get("CG_PG_AI_PASSWORD")}`, "postgres",
      "psql", "-h", "127.0.0.1", "-U", "cg_ai", "-d", "cyberguard", "-Atc", sql], { cwd: newer });
    const agents = asAi("SELECT count(agent_id), count(hostname) FROM ingest.agents");
    assert.equal(agents.status, 0, agents.stderr);
    assert.match(asAi("SELECT org_id FROM ingest.agents").stderr, /permission denied for table agents/);

    // cmdline_ac_013: the installed stack's cg_api reads every column of the table until the step has
    // run, and no database is there for the newer api. One event, for the settings to tell of.
    const clickhouse = (user, password, database, query) => clickhouseAnswer(run("docker", ["compose", "exec", "-T", "clickhouse", "clickhouse-client",
      "--user", user, "--password", readEnv(newer).get(password), "--database", database, "-q", query], { cwd: newer }));
    assert.equal(clickhouse("cg_ingest", "CG_CH_INGEST_PASSWORD", "cyberguard", `INSERT INTO cges_events (agent_id, event_id, class_uid, activity_id, process_pid, process_uid, process_name, time)
      VALUES (generateUUIDv4(), generateUUIDv4(), 1007, 1, 1, 'u', 'n', now64(9))`), "");
    const asApi = (database) => (query) => clickhouse("cg_api", "CG_CH_API_PASSWORD", database, query);
    for (const column of API_EXCLUDED_COLUMNS) {
      assert.equal(asApi("cyberguard")(`SELECT count(${column}) FROM cges_events`), "1", column);
    }
    assert.deepEqual(commandLineTold(asApi("cyberguard")), COMMAND_LINE_PLACES);
    assert.equal(clickhouse("cg_ai", "CG_CH_AI_PASSWORD", "cyberguard_ai", "SELECT count(process_command_line) FROM cges_events"), "1");
    // platform_ac_010: made before the column was there, the view reads it once the migrations have run.
    assert.equal(clickhouse("cg_ai", "CG_CH_AI_PASSWORD", "cyberguard_ai", "SELECT platform FROM cges_events"), "windows");
    assert.equal(clickhouse("cg_ai", "CG_CH_AI_PASSWORD", "cyberguard", "SELECT count() FROM cges_events"), "ACCESS_DENIED");
    assert.equal(asApi("cyberguard_api")("SELECT count() FROM cges_events"), "UNKNOWN_DATABASE");
    // Twice: a step changes nothing when it runs again. The step before it changes nothing after it.
    for (const before of [[], ["clickhouse-api"]]) {
      for (const id of [...before, "clickhouse-api-columns"]) {
        assert.equal(ok("sh", ["-eu", "-c", command(id)], { cwd: newer }), "", id);
      }
      const rights = ok("sh", ["-eu", "-c", command("clickhouse-api-columns-check")], { cwd: newer });
      assert.ok(document.replaceAll("\r", "").includes(`\n${rights}\n`), rights);
      // The one event, with every column the view's user reads.
      const row = asApi("cyberguard_api")("SELECT * FROM cges_events SETTINGS final = 1 FORMAT JSONCompactEachRow");
      assert.equal(JSON.parse(row).length, columnsOf(/^GRANT SELECT\(([^)]*)\)/m.exec(users)[1]).length, row);
      for (const column of ["event_id", ...API_EXCLUDED_COLUMNS]) {
        assert.equal(asApi("cyberguard")(`SELECT ${column} FROM cges_events`), "ACCESS_DENIED", column);
      }
      for (const column of API_EXCLUDED_COLUMNS) {
        assert.equal(asApi("cyberguard_api")(`SELECT ${column} FROM cges_events`), "UNKNOWN_IDENTIFIER", column);
      }
      assert.deepEqual(commandLineTold(asApi("cyberguard_api")), []);
    }
    // cmdview_ac_009: the second view, from its own step, which changes nothing when it runs again.
    assert.equal(asApi("cyberguard_api")("SELECT count() FROM process_command_lines"), "UNKNOWN_TABLE");
    for (let i = 0; i < 2; i++) {
      assert.equal(ok("sh", ["-eu", "-c", command("clickhouse-api-lines")], { cwd: newer }), "");
      const rights = ok("sh", ["-eu", "-c", command("clickhouse-api-lines-check")], { cwd: newer });
      assert.ok(document.replaceAll("\r", "").includes(`\n${rights}\n`), rights);
      assert.equal(asApi("cyberguard_api")("SELECT count(process_command_line) FROM process_command_lines"), "1");
      assert.equal(asApi("cyberguard_api")("SELECT process_command_line FROM cges_events"), "UNKNOWN_IDENTIFIER");
      assert.equal(asApi("cyberguard_api")("SELECT process_user_uid FROM process_command_lines"), "UNKNOWN_IDENTIFIER");
    }
    // platform_ac_010: the accounts' step made the AI's view with the platform, and the view's own changes nothing.
    assert.equal(ok("sh", ["-eu", "-c", command("clickhouse-ai-platform")], { cwd: newer }), "");
    const platform = ok("sh", ["-eu", "-c", command("clickhouse-ai-platform-check")], { cwd: newer });
    assert.ok(document.replaceAll("\r", "").includes(`\n${platform}\n`), platform);
    // And the step of the api's view made it with a Linux logon's three, which the one of its own leaves so.
    assert.equal(ok("sh", ["-eu", "-c", command("clickhouse-api-linux-logons")], { cwd: newer }), "");
    const logons = ok("sh", ["-eu", "-c", command("clickhouse-api-linux-logons-check")], { cwd: newer });
    assert.ok(document.replaceAll("\r", "").includes(`\n${logons}\n`), logons);
    for (const column of LINUX_LOGON) assert.equal(asApi("cyberguard_api")(`SELECT count(${column}) FROM cges_events`), "1", column);
    assertStopped();
    ok("sh", ["-c", command("start")], { cwd: newer });
    for (const service of ["ingest", "api", "dashboard", "proxy"]) {
      assert.equal(states().get(service)?.Health, "healthy", service);
    }
    assert.equal(compose(newer, ["exec", "-T", "api", "node", "dist/cli/forensic-key.js"]), anchor);
    assert.equal(compose(newer, ["exec", "-T", "ingest", "node", "dist/cli/export-ca.js"]), ca);

    // With no key the last block starts nothing.
    ok("sh", ["-c", command("ai-start")], { cwd: newer });
    assert.ok(!states().has("ai") && !states().has("ai-out"));

    // triage_ac_019: with a key and a switch, an event of the upgraded server gets its mark. The
    // data of before is there, and none of it is read: the cursor starts at the switch.
    [vendor, passed] = [await startVendor(), buildPassedImage()];
    const override = join(newer, "docker-compose.override.yml");
    writeFileSync(override, readFileSync(override, "utf8").replaceAll(/cyberguard-ai:\S+/g, () => passed));
    writeKey(newer, vendor);
    ok("sh", ["-c", command("ai-start")], { cwd: newer });
    const stack = stackOf(newer);
    vendor.join(`${project}_ai-net`);
    await until(() => stack.states().get("ai-out")?.Health === "healthy" && stack.states().get("ai")?.Health === "healthy", 90,
      () => `${stack.logs("ai")}\n${stack.logs("ai-out")}`);
    stack.turnOn();
    await until(() => stack.psql("SELECT count(*) FROM ai.cursors WHERE active") === "1", 60, "the reader does not see the switch");
    assert.match(await stack.marked(stack.quietEvent()), /^rated\|low\|$/);
    assert.equal(stack.psql("SELECT count(*) FROM ai.event_marks"), "1");
  } finally {
    vendor?.stop();
    run("docker", ["compose", "--profile", "ai", "down", "-v", "--remove-orphans"], { cwd: newer });
    if (passed) removeImage(passed);
    run("docker", ["compose", "down", "-v", "--remove-orphans"], { cwd: older });
  }
});

// SPEC-042 §Operational §6. The images are this commit's: the version before is its initialisation of
// ClickHouse, and the stores with what its migrations did not have taken away.
test("platform_ac_010: a server as the version before left it goes on after the migrations alone, and the AI's reader and the explorer each after its step", {
  skip: !(IS_ROOT && process.env.CG_TEST_STACK === "1") && "set CG_TEST_STACK=1 as POSIX root",
  timeout: 15 * 60_000,
}, async () => {
  const stack = await makeStack();
  const block = (id) => ok("sh", ["-eu", "-c", command(id)], { cwd: stack.dir, env: stack.env });
  const platforms = () => stack.clickhouse("SELECT DISTINCT platform FROM cyberguard.cges_events ORDER BY platform");
  const base = (class_uid) => ({ event_id: randomUUID(), class_uid, activity_id: 1, time: String(BigInt(Date.now()) * 1_000_000n) });
  const processStart = () => {
    const e = base(1007);
    return { ...e, process: { pid: 4321, uid: `probe:${e.time}`, name: "probe.exe", created_time: e.time, parent_pid: 4, command_line: "probe.exe", image_file_name: "C:\\Probe\\probe.exe" } };
  };
  let vendor;
  let passed;
  try {
    writeFileSync(join(stack.dir, "clickhouse/initdb/10-users.sh"), withoutPlatform(users));
    stack.up();
    await stack.createAdmin();
    await stack.signIn();
    const before = await stack.detects();
    const windows = await enrolledAgent(stack.composeOk, stack.ports);
    assert.equal((await windows([processStart()])).status, 200);
    block("stop");
    stack.clickhouse("ALTER TABLE cyberguard.cges_events DROP COLUMN platform, DROP COLUMN logon_service, DROP COLUMN logon_outcome, DROP COLUMN logon_target_user");
    stack.psql(`ALTER TABLE ingest.agents DROP COLUMN enrolled_platform; DELETE FROM ingest.kysely_migration WHERE name >= '0019';
      ALTER TABLE ai.event_marks DROP CONSTRAINT event_marks_reason; DELETE FROM ai.ai_kysely_migration WHERE name >= '0005'`);

    // The migrations alone: detection and the heartbeats go on, and what was there is of Windows.
    for (const id of ["migrate", "ai-migrate"]) block(id);
    assert.equal(platforms(), "windows");
    assert.equal(stack.psql("SELECT DISTINCT enrolled_platform FROM ingest.agents"), "windows");
    block("start");
    stack.healthy();
    assert.equal((await windows([processStart()])).status, 200);
    const after = await stack.detects();
    assert.equal(platforms(), "windows");

    // Without the api's step every search is a 503, and the alerts and the incidents open all the same.
    const refused = { status: 503, body: { error: "unavailable" } };
    assert.deepEqual(await stack.searches(), refused);
    for (const detected of [before, after]) await stack.pagesOpen(detected);

    // Without the AI's, the reader ends with the line that names what it lacks, and nothing else does.
    [vendor, passed] = [await startVendor(), buildPassedImage()];
    stack.useImage(passed);
    writeKey(stack.dir, vendor);
    block("ai-start");
    vendor.join(`${stack.project}_ai-net`);
    const says = () => `${stack.logs("ai")}\n${stack.logs("ai-out")}`;
    await until(() => stack.logs("ai").includes("cg-ai: fatal: the view cges_events of AI_CH_DB lacks the column platform (47)"), 90, says);
    stack.turnOn();
    const unread = stack.quietEvent();
    for (const detected of [before, after]) await stack.pagesOpen(detected);
    stack.healthy();
    assert.equal(stack.markOf(unread), "");

    // With it, twice, the rights are a new installation's, and Docker starts the reader again by itself.
    for (let i = 0; i < 2; i++) {
      assert.equal(block("clickhouse-ai-platform"), "");
      const rights = block("clickhouse-ai-platform-check");
      assert.ok(document.replaceAll("\r", "").includes(`\n${rights}\n`), rights);
    }
    assert.match(await stack.marked(unread, 180), /^rated\|low\|$/);

    // An agent of Linux: its logon is stored, and the AI leaves it out and says so.
    const linux = await enrolledAgent(stack.composeOk, stack.ports, "linux");
    const logon = {
      ...base(3002), category_uid: 3, status_id: 2, user: { uid: "-", name: "<withheld>", domain: "-" }, service: { name: "ssh" },
      logon_type_id: 10, auth_protocol: "password", auth_protocol_id: 99, src_endpoint: { ip: "203.0.113.24" }, cg_logon_outcome: "no_such_account",
    };
    assert.equal((await linux([logon])).status, 200);
    assert.equal((await linux([processStart()])).status, 400);
    assert.equal(platforms(), "linux\nwindows");
    await until(() => stack.markOf(logon.event_id) === "not_rated||other_platform", 60, () => `'${stack.markOf(logon.event_id)}'\n${says()}`);

    // The api's step, twice: the rights are a new installation's, and the explorer answers with no restart.
    // What was there before says nothing of a Linux logon; the new one says what it is.
    assert.deepEqual(await stack.searches(), refused);
    for (let i = 0; i < 2; i++) {
      assert.equal(block("clickhouse-api-linux-logons"), "");
      const rights = block("clickhouse-api-linux-logons-check");
      assert.ok(document.replaceAll("\r", "").includes(`\n${rights}\n`), rights);
    }
    const sudo = {
      ...base(3002), category_uid: 3, status_id: 1, user: { uid: "1000", name: "made.up", domain: "-" }, service: { name: "sudo" },
      logon_type_id: 99, auth_protocol: "-", auth_protocol_id: 0, cg_target_user: { name: "root" },
    };
    assert.equal((await linux([sudo])).status, 200);
    const found = await stack.searches();
    assert.equal(found.status, 200, JSON.stringify(found.body));
    const members = new Map(found.body.items.map((e) => [e.event_id, LINUX_LOGON.map((name) => e[name])]));
    assert.deepEqual(members.get(logon.event_id), ["ssh", "no_such_account", null]);
    assert.deepEqual(members.get(sudo.event_id), ["sudo", null, "root"]);
    const others = [...members].filter(([id]) => id !== logon.event_id && id !== sudo.event_id);
    assert.ok(others.length >= 4, String(others.length));
    for (const [id, values] of others) assert.deepEqual(values, [null, null, null], id);
    for (const detected of [before, after]) await stack.pagesOpen(detected);
    stack.healthy();
  } finally {
    vendor?.stop();
    stack.down();
    if (passed) removeImage(passed);
  }
});
