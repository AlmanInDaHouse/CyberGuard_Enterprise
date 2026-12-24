// The event readings of LabPolicy.Common.ps1, on the development host, with no lab: their UTC
// windows are the ones asked for. Get-WinEvent -FilterHashtable in Windows PowerShell 5.1 takes a
// UTC DateTime's hour as a local one, so a filter given UTC times reads a window moved by the
// host's UTC offset. Windows alone; CI does not run it. It reads this host's System log and
// changes nothing.
//
//   node --test harness/lab/policy/labpolicy-common.test.mjs
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const common = join(dirname(fileURLToPath(import.meta.url)), "LabPolicy.Common.ps1");
const windows = process.platform === "win32";

// Runs PowerShell that prints one JSON document, and returns it parsed, with some functions of
// LabPolicy.Common.ps1 defined. They are taken out of the file with PowerShell's parser: the file
// as a whole loads only from a script, whose name it reads for its refusals.
function psJson(functions, body, env = {}) {
  const command = `
    $ErrorActionPreference = 'Stop'
    $tokens = $null; $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($env:CG_T_COMMON, [ref]$tokens, [ref]$errors)
    foreach ($name in ($env:CG_T_FUNCTIONS -split ',')) {
      $found = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name }, $true))
      if ($found.Count -ne 1) { throw "LabPolicy.Common.ps1 defines $name $($found.Count) times" }
      . ([scriptblock]::Create($found[0].Extent.Text))
    }
    ${body} | ConvertTo-Json -Depth 4 -Compress`;
  const run = spawnSync(
    "powershell.exe",
    ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", command],
    {
      encoding: "utf8",
      env: { ...process.env, CG_T_COMMON: common, CG_T_FUNCTIONS: functions.join(","), ...env },
      timeout: 120000,
      maxBuffer: 64 * 1024 * 1024,
    },
  );
  assert.equal(run.status, 0, run.stderr);
  return JSON.parse(run.stdout);
}

const wholeSecond = (ms) => new Date(Math.floor(ms / 1000) * 1000).toISOString();

test("Get-LabEvents reads the UTC window it is asked for", { skip: !windows }, (t) => {
  const HOURS = 12;
  const now = Date.now();
  const from = wholeSecond(now - HOURS * 3600 * 1000);
  const to = wholeSecond(now + 1000);
  // The log's newest entries, read with no time filter, say which ones the window holds: read
  // first, so that an entry written meanwhile is not missed by the second reading.
  const first = psJson(
    ["New-LabObject", "Format-LabUtc", "Get-LabEvents"],
    `
    $styles = [System.Globalization.DateTimeStyles]::RoundtripKind
    $from = [datetime]::Parse($env:CG_T_FROM, [cultureinfo]::InvariantCulture, $styles)
    $to = [datetime]::Parse($env:CG_T_TO, [cultureinfo]::InvariantCulture, $styles)
    $log = @(Get-WinEvent -LogName 'System' -MaxEvents 2000 | Where-Object { $_.TimeCreated.ToUniversalTime() -ge $from -and $_.TimeCreated.ToUniversalTime() -le $to })
    [ordered]@{
      offsetMinutes = [TimeZoneInfo]::Local.GetUtcOffset($to).TotalMinutes
      log           = @($log | ForEach-Object { [ordered]@{ recordId = $_.RecordId; timeUtc = Format-LabUtc $_.TimeCreated } })
      read          = @(Get-LabEvents -LogName 'System' -FromUtc $from -ToUtc $to | ForEach-Object { [ordered]@{ recordId = $_.recordId; timeUtc = $_.timeUtc; error = $_.error } })
    }`,
    { CG_T_FROM: from, CG_T_TO: to },
  );
  if (first.offsetMinutes === 0) {
    t.skip("this host's local time is UTC: a window moved by the offset is the same window");
    return;
  }
  if (first.log.length === 0) {
    t.skip(`this host's System log has no entry in the last ${HOURS} hours`);
    return;
  }
  for (const event of first.read) {
    assert.equal(event.error, null);
    assert.ok(
      Date.parse(event.timeUtc) >= Date.parse(from) && Date.parse(event.timeUtc) <= Date.parse(to),
      `${event.timeUtc} is outside ${from} to ${to}`,
    );
  }
  const read = new Set(first.read.map((event) => event.recordId));
  const missed = first.log.filter((event) => !read.has(event.recordId));
  assert.deepEqual(missed, [], `entries of ${from} to ${to} that Get-LabEvents did not read`);

  // A window of two minutes around the newest entry holds it; the same window moved by the
  // offset, before and after, does not.
  const newest = first.log[0];
  const around = Date.parse(newest.timeUtc);
  const offset = Math.abs(first.offsetMinutes) * 60 * 1000;
  const windowsAsked = [0, -offset, offset].map((move) => [
    wholeSecond(around + move - 60 * 1000),
    wholeSecond(around + move + 60 * 1000),
  ]);
  const moved = psJson(
    ["New-LabObject", "Format-LabUtc", "Get-LabEvents"],
    `
    $styles = [System.Globalization.DateTimeStyles]::RoundtripKind
    $read = @()
    foreach ($window in ($env:CG_T_WINDOWS -split ',')) {
      $from, $to = $window -split '/' | ForEach-Object { [datetime]::Parse($_, [cultureinfo]::InvariantCulture, $styles) }
      $read += , [ordered]@{ recordIds = @(Get-LabEvents -LogName 'System' -FromUtc $from -ToUtc $to | ForEach-Object { $_.recordId }) }
    }
    [ordered]@{ windows = $read }`,
    { CG_T_WINDOWS: windowsAsked.map((window) => window.join("/")).join(",") },
  );
  assert.deepEqual(
    moved.windows.map((window) => window.recordIds.includes(newest.recordId)),
    [true, false, false],
    `entry ${newest.recordId} of ${newest.timeUtc}, in its window and in it moved by the offset`,
  );
});

test("Get-LabLogonRecords asks the Security log for the same instants, as local times", { skip: !windows }, () => {
  // The Security log takes elevation to read: a function in Get-WinEvent's place keeps the filter
  // it is given and reads nothing.
  const from = "2026-12-20T10:00:00.0000000Z";
  const to = "2026-12-20T10:30:00.0000000Z";
  const asked = psJson(
    ["New-LabObject", "Test-LabExcludedTarget", "Get-LabLogonRecords"],
    `
    function Get-WinEvent { [CmdletBinding()] param([hashtable]$FilterHashtable) $script:filter = $FilterHashtable }
    $styles = [System.Globalization.DateTimeStyles]::RoundtripKind
    $records = @(Get-LabLogonRecords -FromUtc ([datetime]::Parse($env:CG_T_FROM, [cultureinfo]::InvariantCulture, $styles)) -ToUtc ([datetime]::Parse($env:CG_T_TO, [cultureinfo]::InvariantCulture, $styles)))
    [ordered]@{
      records = $records.Count
      log     = $script:filter.LogName
      ids     = @($script:filter.Id)
      kinds   = @("$($script:filter.StartTime.Kind)", "$($script:filter.EndTime.Kind)")
      times   = @($script:filter.StartTime.ToUniversalTime().ToString('o'), $script:filter.EndTime.ToUniversalTime().ToString('o'))
    }`,
    { CG_T_FROM: from, CG_T_TO: to },
  );
  assert.deepEqual(asked, {
    records: 0,
    log: "Security",
    ids: [4624, 4625],
    kinds: ["Local", "Local"],
    times: [from, to],
  });
});

test("every event filter of LabPolicy.Common.ps1 gives local times", () => {
  const source = readFileSync(common, "utf8");
  const times = source.match(/\b(?:StartTime|EndTime)\s*=\s*[^;\r\n}]+/g) ?? [];
  assert.equal(times.length, 4, "the filters of Get-LabEvents and Get-LabLogonRecords");
  for (const time of times) assert.match(time, /\.ToLocalTime\(\)\s*$/);
  assert.equal((source.match(/Get-WinEvent -FilterHashtable (?:\$filter|@\{)/g) ?? []).length, 2);
});
