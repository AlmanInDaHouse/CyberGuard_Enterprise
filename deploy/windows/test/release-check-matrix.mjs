// SPEC-024 Amendment 2026-11-14, points 2 and 6, with its *Tests*, and the Amendment 2026-11-19,
// point 11 (the cg-setup asset): the release's check passes the
// assets of one release and refuses each wrong set, naming the check that refuses it. This builds
// the MSI and the setup at <version> from the executables given, and the wrong cases a build makes:
// a test-build MSI (a custom action), a setup around a second build of the MSI, an MSI around
// another executable, a setup of another version (around a copy of cg-setup.exe whose version
// strings were changed for the test), and, when they are given, a development executable of the
// agent and a development cg-setup.exe as the cg-setup asset; and a cg-setup asset that is a copy
// of the one built with one byte appended, a file changed for the test. The Amendment 2026-12-05
// (third) adds three cases made from built files (release-fixtures.mjs): a copy of the setup with
// one byte of its engine's .text changed, a copy of the MSI with an MsiEmbeddedUI row added through
// msi.dll, with a setup built around it, and a copy of the raw executable whose version resource
// holds a second string table, with an MSI and a setup built around it. SPEC-029 §Data contracts §1
// adds the notices: every MSI is built with the notices file the generator writes for its version,
// the asset the check is given, and two cases: a notices asset that is not the MSI's (one byte
// appended), and an MSI and a setup around a notices file whose line endings are CRLF. Then it
// runs `.github/scripts/release-windows.mjs check` on each set, the cg-setup asset being the
// cg-setup.exe given but in the cases made for it, and --packages, when given, passed on: the
// nuget folder the local gate's own restore used (the Amendment 2026-12-05 (third), point 6). It
// needs the pins restored and verified (README.md); building installs nothing, and the check runs
// neither the MSI nor the setup. From the repository root:
//   node deploy/windows/test/release-check-matrix.mjs [--packages <dir>] <cg-agent.exe> <cg-setup.exe> <version> [<development cg-agent.exe> [<development cg-setup.exe>]]
import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { EMBEDDED_UI, changeMsi, section, withSecondStringTable } from "./release-fixtures.mjs";

const SCRIPT = resolve(".github/scripts/release-windows.mjs");
const { CHECKS, readResources, readVersionInfo } = await import(pathToFileURL(SCRIPT).href);
if (CHECKS.length !== 25) {
  console.error(`the script names ${CHECKS.length} checks, not the 25 of point 2, point 11, the Amendment 2026-12-05 (third) and SPEC-029`);
  process.exit(1);
}

const argv = process.argv.slice(2);
const packagesAt = argv.indexOf("--packages");
const packages = packagesAt === -1 ? undefined : argv[packagesAt + 1];
if (packagesAt !== -1) argv.splice(packagesAt, 2);
const [agentArg, setupArg, version, devArg, devSetupArg] = argv;
const agentExe = agentArg ? resolve(agentArg) : undefined;
const setupExe = setupArg ? resolve(setupArg) : undefined;
const devExe = devArg ? resolve(devArg) : undefined;
const devSetupExe = devSetupArg ? resolve(devSetupArg) : undefined;
if (
  !agentExe ||
  !existsSync(agentExe) ||
  !setupExe ||
  !existsSync(setupExe) ||
  !/^\d+\.\d+\.\d+$/.test(version ?? "") ||
  (devExe !== undefined && !existsSync(devExe)) ||
  (devSetupExe !== undefined && !existsSync(devSetupExe)) ||
  (packagesAt !== -1 && (!packages || !existsSync(packages)))
) {
  console.error(
    "usage: node deploy/windows/test/release-check-matrix.mjs [--packages <dir>] <cg-agent.exe> <cg-setup.exe> <version> [<development cg-agent.exe> [<development cg-setup.exe>]]",
  );
  process.exit(2);
}
// Another version of the same length, so that a version string can be changed in place.
const [major, minor, patch] = version.split(".").map(Number);
const otherPatch = String(patch + 1).length === String(patch).length ? patch + 1 : patch - 1;
const other = `${major}.${minor}.${otherPatch}`;

const CWD = resolve("deploy/windows");
const scratch = mkdtempSync(join(tmpdir(), "cg-release-matrix-"));

function build(project, release, properties, extra = []) {
  const env = { ...process.env, DOTNET_CLI_TELEMETRY_OPTOUT: "1", DOTNET_NOLOGO: "1" };
  env.CG_RELEASE_VERSION = release;
  const out = mkdtempSync(join(scratch, "out-"));
  const r = spawnSync(
    "dotnet",
    ["build", "--no-incremental", project, "-c", "Release", ...properties, `-p:OutputPath=${out}\\`, ...extra],
    { env, encoding: "utf8", cwd: CWD },
  );
  const file = join(out, project.startsWith("msi/") ? `cyberguard-agent-${release}-x64.msi` : `cyberguard-agent-${release}-x64-setup.exe`);
  if (r.status !== 0 || !existsSync(file)) {
    console.log(`${r.stdout ?? ""}${r.stderr ?? ""}`.split(/\r?\n/).filter((l) => /error/i.test(l)).join("\n"));
    console.error(`${project} at ${release} (${properties.join(" ")} ${extra.join(" ")}) did not build`);
    rmSync(scratch, { recursive: true, force: true });
    process.exit(1);
  }
  return file;
}
const msi = (release, exe, extra = [], notices = noticesAt[release]) =>
  build("msi/CyberGuardAgent.wixproj", release, [`-p:AgentExe=${exe}`, `-p:NoticesFile=${notices}`], extra);
const setup = (release, msiFile, setupFile) => build("bundle/CyberGuardSetup.wixproj", release, [`-p:Msi=${msiFile}`, `-p:SetupExe=${setupFile}`]);

/** A copy of cg-setup.exe whose FileVersion and ProductVersion strings read `to`: a file changed for the test. */
function setupExeAt(to) {
  const buf = Buffer.from(readFileSync(setupExe));
  const [r] = readResources(buf).filter((x) => x.type === 16);
  const region = buf.subarray(r.offset, r.offset + r.size);
  for (const key of ["FileVersion", "ProductVersion"]) {
    const at = region.indexOf(Buffer.from(`${key}\0`, "utf16le"));
    const value = at === -1 ? -1 : region.indexOf(Buffer.from(version, "utf16le"), at);
    if (value === -1) {
      console.error(`cg-setup.exe's ${key} does not read ${version}`);
      process.exit(1);
    }
    Buffer.from(to, "utf16le").copy(region, value);
  }
  const file = join(mkdtempSync(join(scratch, "exe-")), "cg-setup.exe");
  writeFileSync(file, buf);
  return file;
}

/** A cg-setup asset that is the cg-setup.exe given with one byte appended: its resources and imports read as the built one's. */
function appendedAsset() {
  const file = join(mkdtempSync(join(scratch, "asset-")), `cg-setup-${version}-x86_64-pc-windows-msvc.exe`);
  writeFileSync(file, Buffer.concat([readFileSync(setupExe), Buffer.from([0])]));
  return file;
}

/** A copy of a setup with one byte of its engine's .text changed: a file changed for the test. */
function engineChanged(file) {
  const buf = Buffer.from(readFileSync(file));
  buf[section(buf, ".text").raw + 0x100] ^= 1;
  const out = join(mkdtempSync(join(scratch, "engine-")), `cyberguard-agent-${version}-x64-setup.exe`);
  writeFileSync(out, buf);
  return out;
}

/** A copy of an MSI with an MsiEmbeddedUI row added through msi.dll. */
function embeddedUi(file) {
  const out = join(mkdtempSync(join(scratch, "embedded-")), `cyberguard-agent-${version}-x64.msi`);
  copyFileSync(file, out);
  changeMsi(out, EMBEDDED_UI);
  return out;
}

/** A copy of the raw executable whose version resource holds a second string table. */
function secondStringTable() {
  const out = join(mkdtempSync(join(scratch, "tables-")), "cg-agent.exe");
  writeFileSync(out, withSecondStringTable(readFileSync(agentExe), { readResources, readVersionInfo }));
  return out;
}

// The notices file the generator writes for each version (SPEC-029 §Data contracts §1), and two
// copies changed for the test: one byte appended, and its line endings CRLF.
const { writeNotices } = await import(pathToFileURL(resolve(".github/scripts/windows-notices.mjs")).href);
const noticesAt = {};
for (const v of [version, other]) noticesAt[v] = writeNotices(v, join(mkdtempSync(join(scratch, "notices-")), `cyberguard-agent-${v}-x64-third-party-notices.txt`));
const appendedNotices = join(mkdtempSync(join(scratch, "notices-")), `cyberguard-agent-${version}-x64-third-party-notices.txt`);
writeFileSync(appendedNotices, Buffer.concat([readFileSync(noticesAt[version]), Buffer.from("x")]));
const crlfNotices = join(mkdtempSync(join(scratch, "notices-")), `cyberguard-agent-${version}-x64-third-party-notices.txt`);
writeFileSync(crlfNotices, readFileSync(noticesAt[version], "utf8").split(String.fromCharCode(10)).join(String.fromCharCode(13, 10)));

console.log(`building the MSIs and setups at ${version} (and ${other})`);
const right = msi(version, agentExe);
const rightSetup = setup(version, right, setupExe);
const testBuild = msi(version, agentExe, ["-p:CgInjectFailure=1"]);
const secondBuild = msi(version, agentExe);
const aroundOther = msi(version, devExe ?? setupExe);
const otherMsi = msi(other, agentExe);
const withEmbeddedUi = embeddedUi(right);
const twoTables = secondStringTable();
const aroundTwoTables = msi(version, twoTables);
const aroundCrlf = msi(version, agentExe, [], crlfNotices);

// [label, --version, --exe, --msi, --setup, --setup-exe, --setup-asset, the checks that must fail
//  (none: all pass), --notices (the notices of <version> by default)]
const CASES = [
  ["the release's assets", version, agentExe, right, rightSetup, setupExe, setupExe, []],
  ["a test-build MSI (a custom action)", version, agentExe, testBuild, setup(version, testBuild, setupExe), setupExe, setupExe, ["msi custom actions"]],
  ["a setup around a second build of the MSI", version, agentExe, right, setup(version, secondBuild, setupExe), setupExe, setupExe, ["setup msi payload"]],
  [
    `an MSI around another executable (${devExe ? "a development build" : "cg-setup.exe"})`,
    version,
    agentExe,
    aroundOther,
    setup(version, aroundOther, setupExe),
    setupExe,
    setupExe,
    ["msi agent payload"],
  ],
  [
    `a setup of another version (${other})`,
    version,
    agentExe,
    right,
    setup(other, otherMsi, setupExeAt(other)),
    setupExe,
    setupExe,
    ["setup version resource", "setup registered version", "setup msi payload", "setup cg-setup.exe payloads"],
  ],
  [
    `assets of ${version} checked as ${other}`,
    other,
    agentExe,
    right,
    rightSetup,
    setupExe,
    setupExe,
    ["agent --version", "agent version resource", "cg-setup.exe version resource", "msi product version", "setup version resource", "setup registered version", "notices file"],
  ],
  ["a notices asset that is not the MSI's (one byte appended)", version, agentExe, right, rightSetup, setupExe, setupExe, ["msi notices payload"], appendedNotices],
  [
    "an MSI and a setup around a notices file with CRLF line endings",
    version,
    agentExe,
    aroundCrlf,
    setup(version, aroundCrlf, setupExe),
    setupExe,
    setupExe,
    ["notices file"],
    crlfNotices,
  ],
  ["a cg-setup asset that is not the one built (one byte appended)", version, agentExe, right, rightSetup, setupExe, appendedAsset(), ["cg-setup.exe asset"]],
  ["a setup whose engine's .text has one byte changed", version, agentExe, right, engineChanged(rightSetup), setupExe, setupExe, ["setup engine"]],
  ["an MSI with an MsiEmbeddedUI row (through msi.dll)", version, agentExe, withEmbeddedUi, setup(version, withEmbeddedUi, setupExe), setupExe, setupExe, ["msi embedded ui and chainer"]],
  [
    "a raw executable whose version resource holds a second string table",
    version,
    twoTables,
    aroundTwoTables,
    setup(version, aroundTwoTables, setupExe),
    setupExe,
    setupExe,
    ["agent string tables"],
  ],
  ...(devExe ? [["a development executable", version, devExe, right, rightSetup, setupExe, setupExe, ["agent --version", "agent version resource", "msi agent payload"]]] : []),
  ...(devSetupExe
    ? [["a development cg-setup.exe as the cg-setup asset", version, agentExe, right, rightSetup, setupExe, devSetupExe, ["cg-setup.exe version resource", "cg-setup.exe asset"]]]
    : []),
];

// A FAIL line that must also say why: a development executable's version resource fails for its
// pre-release flag (point 8), not for its version alone.
const REASONS = {
  "a development executable": { "agent version resource": /pre-release/ },
  "a development cg-setup.exe as the cg-setup asset": { "cg-setup.exe version resource": /pre-release/ },
  "a setup whose engine's .text has one byte changed": { "setup engine": /\.text is not byte-identical to burn\.exe's/ },
  "an MSI with an MsiEmbeddedUI row (through msi.dll)": { "msi embedded ui and chainer": /MsiEmbeddedUI table holds InjectedUI/ },
  "a raw executable whose version resource holds a second string table": { "agent string tables": /2 string tables/ },
  "a notices asset that is not the MSI's (one byte appended)": { "msi notices payload": /is not the notices asset/ },
  "an MSI and a setup around a notices file with CRLF line endings": { "notices file": /CR line endings/ },
};

let failed = 0;
for (const [label, v, exe, msiFile, setupFile, setupExeFile, setupAssetFile, expected, notices = noticesAt[version]] of CASES) {
  const r = spawnSync(
    process.execPath,
    [
      SCRIPT,
      "check",
      "--version",
      v,
      "--exe",
      exe,
      "--msi",
      msiFile,
      "--setup",
      setupFile,
      "--setup-exe",
      setupExeFile,
      "--setup-asset",
      setupAssetFile,
      "--notices",
      notices,
      ...(packages ? ["--packages", packages] : []),
    ],
    { encoding: "utf8" },
  );
  const lines = (r.stdout ?? "").split(/\r?\n/).filter((l) => /^(PASS|FAIL) /.test(l));
  // Each of the checks once, in CHECKS's order, PASS unless it is one the case expects to fail.
  const want = CHECKS.map((c) => `${expected.includes(c) ? "FAIL" : "PASS"} ${c}`);
  const got = lines.map((l) => /^((?:PASS|FAIL) [^:]+)/.exec(l)[1]);
  const problems = expected.filter((c) => !CHECKS.includes(c)).map((c) => `${c} is not a check`);
  if (got.join("\n") !== want.join("\n")) problems.push(`its lines read ${JSON.stringify(got)}, not ${JSON.stringify(want)}`);
  if (r.status !== (expected.length === 0 ? 0 : 1)) problems.push(`exit ${r.status}`);
  for (const [name, reason] of Object.entries(REASONS[label] ?? {})) {
    const line = lines.find((l) => l.startsWith(`FAIL ${name}:`));
    if (!line || !reason.test(line)) problems.push(`its ${name} line does not match ${reason}: ${line ?? "(none)"}`);
  }
  const ok = problems.length === 0;
  console.log(
    expected.length === 0
      ? `${ok ? "PASS" : "FAIL"} ${label} passes all ${CHECKS.length} checks: exit ${r.status}`
      : `${ok ? "PASS" : "FAIL"} ${label} refused by exactly ${expected.join(", ")}: exit ${r.status}`,
  );
  for (const p of problems) console.log(`  ${p}`);
  if (!ok) {
    failed += 1;
    console.log(`${r.stdout ?? ""}${r.stderr ?? ""}`.split(/\r?\n/).filter((l) => l.startsWith("FAIL ") || /error/i.test(l)).map((l) => `  ${l}`).join("\n"));
  }
}
rmSync(scratch, { recursive: true, force: true });
console.log(failed === 0 ? "release check matrix: all cases passed" : `release check matrix: ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
