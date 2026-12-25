// SPEC-024 Amendment 2026-11-14, points 2, 3 and 6, with its *Tests*, and the Amendment
// 2026-11-19, point 11 (cg-setup.exe an asset of its own): the script the release's
// agent job and package-ci's dry run use to check the Windows assets and to build and check the
// source archive (.github/scripts/release-windows.mjs). Each check is seen refusing a case made
// for it: a copy of a built file changed for the test (a foreign import, another message entry,
// the pre-release flag, another version string, an MSI with a second file, a Binary table or a
// custom action), crafted archives (a converted LICENSE.TXT, a file missing, a file added, a byte
// changed), and a local upstream whose tag or tree is not the pinned one. The Amendment 2026-12-05
// (third)'s checks are seen refusing theirs (release-fixtures.mjs makes the files): a version
// resource with a second string table, an MsiEmbeddedUI or MsiEmbeddedChainer row, a manifest with
// an external payload, a DownloadUrl or a seventh UX payload, a theme file, logo.png or the
// bootstrapper application changed, a second MSI payload, an engine whose code or headers differ
// from the pinned burn.exe's, a pinned package missing from the folder or not its pinned bytes, a
// zip library without an x64 wixstdba.exe, and a check run with NUGET_PACKAGES set, which reads the
// default folder. The tests of the pinned packages read the default nuget folder, and skip when
// the packages are not restored there, unless CG_REQUIRE_RELEASE_FILES=1. The readers are run on
// the binaries a build made, given by path:
//   CG_TEST_AGENT_EXE  cg-agent.exe, a release build
//   CG_TEST_SETUP_EXE  cg-setup.exe, a release build (the release's cg-setup asset)
//   CG_TEST_MSI        the MSI built around CG_TEST_AGENT_EXE
//   CG_TEST_SETUP      the setup built around CG_TEST_MSI and CG_TEST_SETUP_EXE
//   CG_TEST_NOTICES    the notices asset, which CG_TEST_MSI installs (SPEC-029 §Data contracts §1)
//   CG_TEST_VERSION    the version they were built at (1.2.3 when unset)
// A test whose files are not given skips, unless CG_REQUIRE_RELEASE_FILES=1, when it fails.
// Nothing here installs or runs the MSI or the setup; the MSI is opened through msi.dll.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { gunzipSync, gzipSync } from "node:zlib";
import {
  BURN_ENTRY,
  CHECKS,
  EXTENSION_ENTRY,
  FETCH_CHECKS,
  SETUP_SOURCES,
  SETUP_SYSTEM_DLLS,
  SYSTEM_DLLS,
  UX_PAYLOADS,
  WIX_COPYRIGHT_LINE,
  WIX_REMOTE,
  agentVersionProblems,
  blobId,
  buildArchive,
  containerProblems,
  defaultPackagesFolder,
  engineProblems,
  extractSetup,
  foreignImports,
  gitEnvironment,
  importProblems,
  messageIdProblems,
  msiCustomActionProblems,
  msiEmbeddedProblems,
  msiFileProblems,
  msiVersionProblems,
  noticesFileProblems,
  parseManifest,
  payloadProblems,
  readBootstrapperLibrary,
  readImportEntries,
  readImports,
  readManagedResources,
  readMessageIds,
  readMsi,
  readPeLayout,
  readPinnedPackage,
  readResources,
  readTarGz,
  readVersionInfo,
  readZip,
  registeredVersionProblems,
  setupAssetProblems,
  setupCopyrightProblems,
  setupExeVersionProblems,
  setupVersionProblems,
  stringTableProblems,
  treeId,
  uxProblems,
  verifyArchive,
  versionOutputProblems,
  x64Wixstdba,
} from "../../../.github/scripts/release-windows.mjs";
import { EMBEDDED_CHAINER, EMBEDDED_UI, changeMsi, peImage, section, withSecondStringTable, zip } from "./release-fixtures.mjs";

const REPO = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const SCRIPT = join(REPO, ".github", "scripts", "release-windows.mjs");
const VERSION = process.env.CG_TEST_VERSION ?? "1.2.3";
const REQUIRE = process.env.CG_REQUIRE_RELEASE_FILES === "1";

/** A test of the files a build made: it skips when they are not given, or fails if they must be. */
function releaseTest(name, vars, fn) {
  const missing = vars.filter((v) => !process.env[v] || !existsSync(process.env[v]));
  const skip = missing.length > 0 && !REQUIRE ? `${missing.join(", ")} not given` : false;
  test(name, { skip }, () => {
    assert.deepEqual(missing, [], `CG_REQUIRE_RELEASE_FILES=1 and ${missing.join(", ")} not given`);
    return fn(...vars.map((v) => process.env[v]));
  });
}

function withTemp(fn) {
  const dir = mkdtempSync(join(tmpdir(), "cg-release-test-"));
  try {
    return fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

// --- The import allowlist and the problems, on values made for them -----------------------

test("the import allowlist is package_executable.rs's SYSTEM_DLLS", () => {
  const rust = readFileSync(join(REPO, "agent", "cg-agent", "tests", "package_executable.rs"), "utf8");
  const block = /const SYSTEM_DLLS: \[&str; (\d+)\] = \[([^\]]*)\];/.exec(rust);
  assert.ok(block, "package_executable.rs declares SYSTEM_DLLS");
  const names = [...block[2].matchAll(/"([^"]+)"/g)].map((m) => m[1]);
  assert.equal(names.length, Number(block[1]));
  assert.deepEqual([...SYSTEM_DLLS], names);
});

test("an import outside the system DLLs and the API sets other than the C runtime's is foreign", () => {
  assert.deepEqual(foreignImports(["KERNEL32.dll", "ntdll.dll", "api-ms-win-core-synch-l1-2-0.dll", "WS2_32.dll"]), []);
  assert.deepEqual(foreignImports(["kernel32.dll", "api-ms-win-crt-runtime-l1-1-0.dll", "VCRUNTIME140.dll", "foreign.dll"]), [
    "api-ms-win-crt-runtime-l1-1-0.dll",
    "VCRUNTIME140.dll",
    "foreign.dll",
  ]);
  assert.deepEqual(importProblems(["kernel32.dll", "advapi32.dll"]), []);
  assert.match(importProblems(["kernel32.dll", "foreign.dll"])[0] ?? "", /foreign\.dll/);
  assert.match(importProblems([])[0] ?? "", /no import/);
});

// The Amendment 2026-11-19, point 11: cg-setup.exe's imports name only DLLs every supported Windows
// ships. Its dialog imports user32.dll and its reading of the installed agent's version
// version.dll, both beside the agent's list.
test("cg-setup.exe's import allowlist is the agent's with version.dll and without powrprof.dll, and names the file it refuses", () => {
  const agents = SYSTEM_DLLS.filter((dll) => dll !== "powrprof.dll");
  assert.equal(agents.length, SYSTEM_DLLS.length - 1);
  assert.deepEqual([...SETUP_SYSTEM_DLLS], [...agents, "version.dll"].sort());
  assert.ok(SETUP_SYSTEM_DLLS.includes("user32.dll"));
  assert.deepEqual(foreignImports(["powrprof.dll"], SETUP_SYSTEM_DLLS), ["powrprof.dll"]);
  const setup = { allowed: SETUP_SYSTEM_DLLS, file: "cg-setup.exe" };
  assert.deepEqual(foreignImports(["USER32.dll", "VERSION.dll", "kernel32.dll"], SETUP_SYSTEM_DLLS), []);
  assert.deepEqual(importProblems(["kernel32.dll", "user32.dll", "version.dll", "api-ms-win-core-synch-l1-2-0.dll"], setup), []);
  // The agent's list stays its own: version.dll is foreign to the agent.
  assert.deepEqual(foreignImports(["kernel32.dll", "user32.dll", "powrprof.dll", "version.dll"]), ["version.dll"]);
  assert.match(importProblems(["kernel32.dll", "version.dll"])[0] ?? "", /^cg-agent\.exe needs a DLL the endpoint may not have: version\.dll$/);
  assert.match(importProblems(["kernel32.dll", "foreign.dll", "VCRUNTIME140.dll"], setup)[0] ?? "", /^cg-setup\.exe needs a DLL the endpoint may not have: foreign\.dll, VCRUNTIME140\.dll$/);
  assert.match(importProblems([], setup)[0] ?? "", /no import/);
});

test("the cg-setup.exe asset is byte-identical to the cg-setup.exe built", () => {
  const built = Buffer.from("MZ the cg-setup.exe built");
  assert.deepEqual(setupAssetProblems(Buffer.from(built), built), []);
  const appended = Buffer.concat([built, Buffer.from([0])]);
  assert.match(setupAssetProblems(appended, built).join(), /^the cg-setup\.exe asset is not byte-identical to the cg-setup\.exe built/);
  const changed = Buffer.from(built);
  changed[3] ^= 1;
  assert.equal(setupAssetProblems(changed, built).length, 1);
});

/**
 * A minimal PE32+ image whose only import is a delay-loaded one, made for the test: a DOS header
 * with e_lfanew, "PE\0\0", a COFF header with one section and a 240-byte optional header (magic
 * 0x20B, 16 data directories, the import directory, 1, empty), and in its one section (RVA 0x1000,
 * file offset 0x200) the delay-import descriptor directory 13 points at, its name at RVA 0x1100.
 * With grAttrs 1 the descriptor holds RVAs; with 0, virtual addresses, the image base added.
 */
function delayImportImage(name, { grAttrs = 1, imageBase = 0x140000000n } = {}) {
  const buf = Buffer.alloc(0x400);
  buf.write("MZ", 0, "latin1");
  buf.writeUInt32LE(0x40, 0x3c);
  const pe = 0x40;
  buf.write("PE\0\0", pe, "latin1");
  buf.writeUInt16LE(0x8664, pe + 4);
  buf.writeUInt16LE(1, pe + 6);
  buf.writeUInt16LE(240, pe + 20);
  const optional = pe + 24;
  buf.writeUInt16LE(0x20b, optional);
  buf.writeBigUInt64LE(imageBase, optional + 24);
  buf.writeUInt32LE(16, optional + 108);
  buf.writeUInt32LE(0x1000, optional + 112 + 13 * 8);
  buf.writeUInt32LE(64, optional + 112 + 13 * 8 + 4);
  const section = optional + 240;
  buf.write(".didat", section, "latin1");
  buf.writeUInt32LE(0x200, section + 8);
  buf.writeUInt32LE(0x1000, section + 12);
  buf.writeUInt32LE(0x200, section + 16);
  buf.writeUInt32LE(0x200, section + 20);
  // The descriptor at RVA 0x1000, the all-zero one that ends the table after it.
  buf.writeUInt32LE(grAttrs, 0x200);
  buf.writeUInt32LE(grAttrs & 1 ? 0x1100 : Number(imageBase) + 0x1100, 0x204);
  buf.write(`${name}\0`, 0x300, "latin1");
  return buf;
}

test("a delay-loaded import is read, and a foreign one is refused", () => {
  const image = delayImportImage("foreign.dll");
  assert.deepEqual(readImports(image), ["foreign.dll"]);
  assert.deepEqual(readImportEntries(image), [{ name: "foreign.dll", offset: 0x300 }]);
  assert.match(importProblems(readImports(image)).join(), /foreign\.dll/);
  // A descriptor of virtual addresses (grAttrs bit 0 clear): the image base is taken off its name's.
  const va = delayImportImage("foreign.dll", { grAttrs: 0, imageBase: 0x400000n });
  assert.deepEqual(readImports(va), ["foreign.dll"]);
  assert.match(importProblems(readImports(va)).join(), /foreign\.dll/);
  // A system DLL delay-loaded is not foreign.
  assert.deepEqual(importProblems(readImports(delayImportImage("wevtapi.dll"))), []);
});

const INFO = {
  fileVersion: [1, 2, 3, 0],
  productVersion: [1, 2, 3, 0],
  fileFlags: 0,
  fileFlagsMask: 0x3f,
  strings: { FileVersion: "1.2.3", ProductVersion: "1.2.3", LegalCopyright: "Copyright (c) CyberGuard" },
};

test("the agent's version resource is X.Y.Z.0 and X.Y.Z, without the pre-release flag", () => {
  assert.deepEqual(agentVersionProblems(INFO, "1.2.3"), []);
  const cases = [
    ["another numeric file version", { fileVersion: [1, 2, 4, 0] }, /file version 1\.2\.4\.0/],
    ["a fourth numeric field", { productVersion: [1, 2, 3, 1] }, /product version 1\.2\.3\.1/],
    ["another FileVersion string", { strings: { ...INFO.strings, FileVersion: "1.2.3-dev" } }, /FileVersion "1\.2\.3-dev"/],
    ["no ProductVersion string", { strings: { FileVersion: "1.2.3" } }, /ProductVersion/],
    ["the pre-release flag", { fileFlags: 0x2 }, /pre-release/],
  ];
  for (const [name, change, expected] of cases) {
    const problems = agentVersionProblems({ ...INFO, ...change }, "1.2.3");
    assert.ok(problems.some((p) => expected.test(p)), `${name}: ${JSON.stringify(problems)}`);
  }
});

test("cg-setup.exe's ProductVersion string is X.Y.Z, without the pre-release flag", () => {
  assert.deepEqual(setupExeVersionProblems(INFO, "1.2.3"), []);
  assert.match(setupExeVersionProblems(INFO, "1.2.4")[0] ?? "", /ProductVersion "1\.2\.3"/);
  assert.match(setupExeVersionProblems({ ...INFO, fileFlags: 0x3 }, "1.2.3")[0] ?? "", /pre-release/);
});

test("the setup's ProductVersion string is X.Y.Z and its copyright holds WiX's line", () => {
  assert.deepEqual(setupVersionProblems(INFO, "1.2.3"), []);
  assert.match(setupVersionProblems(INFO, "1.2.4")[0] ?? "", /ProductVersion "1\.2\.3"/);
  const point10 = `Copyright (c) CyberGuard. Burn engine: ${WIX_COPYRIGHT_LINE}`;
  assert.deepEqual(setupCopyrightProblems({ strings: { LegalCopyright: point10 } }), []);
  assert.match(setupCopyrightProblems(INFO)[0] ?? "", /LegalCopyright "Copyright \(c\) CyberGuard"/);
  assert.match(setupCopyrightProblems({ strings: {} })[0] ?? "", /LegalCopyright/);
});

test("the message table holds entries 1000 to 1003, and neither 999 nor 1004", () => {
  assert.deepEqual(messageIdProblems([1000, 1001, 1002, 1003]), []);
  // Point 2 names those two neighbours; an entry it does not name is not its refusal.
  assert.deepEqual(messageIdProblems([1000, 1001, 1002, 1003, 2000]), []);
  assert.match(messageIdProblems([999, 1000, 1001, 1002, 1003]).join(), /999/);
  assert.match(messageIdProblems([1000, 1001, 1002, 1003, 1004]).join(), /1004/);
  assert.match(messageIdProblems([1000, 1001, 1003]).join(), /1002/);
  assert.match(messageIdProblems([]).join(), /1000/);
});

test("the agent's --version prints cg-agent X.Y.Z", () => {
  assert.deepEqual(versionOutputProblems("cg-agent 1.2.3\r\n", "1.2.3"), []);
  assert.match(versionOutputProblems("cg-agent 1.2.3-dev\n", "1.2.3")[0] ?? "", /cg-agent 1\.2\.3-dev/);
  assert.match(versionOutputProblems("", "1.2.3")[0] ?? "", /cg-agent 1\.2\.3/);
});

const MSI = {
  tables: ["_Validation", "Component", "File", "Property"],
  productVersion: ["1.2.3"],
  files: [
    { key: "cg_agent_exe", name: "cg-agent.exe" },
    { key: "third_party_notices", name: "THIRD-P~1.TXT|THIRD-PARTY-NOTICES.txt" },
  ],
  customActions: [],
  binaries: [],
  embeddedUi: [],
  embeddedChainers: [],
};

test("the MSI is version X.Y.Z, holds the agent's file and the notices alone, and no custom action", () => {
  assert.deepEqual(msiVersionProblems(MSI, "1.2.3"), []);
  assert.deepEqual(msiFileProblems(MSI), []);
  assert.deepEqual(msiCustomActionProblems(MSI), []);
  assert.deepEqual(msiFileProblems({ ...MSI, files: [{ key: "a", name: "CG-AGE~1.EXE|cg-agent.exe" }, { key: "b", name: "THIRD-PARTY-NOTICES.txt" }] }), []);
  assert.deepEqual(msiCustomActionProblems({ ...MSI, tables: [...MSI.tables, "CustomAction"] }), []);
  assert.match(msiVersionProblems(MSI, "1.2.4")[0] ?? "", /ProductVersion 1\.2\.3/);
  assert.match(msiVersionProblems({ ...MSI, productVersion: [] }, "1.2.3")[0] ?? "", /ProductVersion/);
  // SPEC-029 notices_ac_002: the two files, in place of point 2's one.
  assert.match(msiFileProblems({ ...MSI, files: [...MSI.files, { key: "b", name: "other.dll" }] })[0] ?? "", /^the File table holds 3 files, not two:/);
  assert.match(msiFileProblems({ ...MSI, files: MSI.files.slice(0, 1) })[0] ?? "", /^the File table holds 1 files, not two: cg_agent_exe \(cg-agent\.exe\)$/);
  assert.match(msiFileProblems({ ...MSI, files: [{ key: "a", name: "cg-setup.exe" }, MSI.files[1]] })[0] ?? "", /^the File table's files are cg-setup\.exe and THIRD-PARTY-NOTICES\.txt, not cg-agent\.exe and THIRD-PARTY-NOTICES\.txt$/);
  assert.match(msiFileProblems({ ...MSI, files: [MSI.files[0], { key: "n", name: "NOTICES.txt" }] })[0] ?? "", /NOTICES\.txt, not cg-agent\.exe and THIRD-PARTY-NOTICES\.txt/);
  assert.match(msiFileProblems({ ...MSI, files: [] })[0] ?? "", /0 files/);
  assert.match(msiCustomActionProblems({ ...MSI, tables: [...MSI.tables, "Binary"] }).join(), /Binary table/);
  assert.match(
    msiCustomActionProblems({ ...MSI, tables: [...MSI.tables, "CustomAction"], customActions: ["CgInjectedFailure"] }).join(),
    /CgInjectedFailure/,
  );
});

const MANIFEST = `﻿<?xml version="1.0" encoding="utf-8"?><BurnManifest xmlns="http://wixtoolset.org/schemas/v4/2008/Burn"><UX PrimaryPayloadId="Ba"><Payload Id="u" FilePath="thm.xml" SourcePath="u0" /><Payload Id="Ba" FilePath="wixstdba.exe" SourcePath="u3" /></UX><Container Id="WixAttachedContainer" FilePath="s.exe" Attached="yes" /><Payload Id="Preflight" FilePath="preflight\\cg-setup.exe" FileSize="3" Packaging="embedded" SourcePath="a0" Container="WixAttachedContainer" /><Payload Id="Agent" FilePath="cyberguard-agent-1.2.3-x64.msi" Packaging="embedded" SourcePath="a1" Container="WixAttachedContainer" /><Payload Id="Purge" FilePath="purge\\cg-setup.exe" Packaging="embedded" SourcePath="a2" Container="WixAttachedContainer" /><Payload Id="Configure" FilePath="configure\\cg-setup.exe" Packaging="embedded" SourcePath="a3" Container="WixAttachedContainer" /><Registration Code="{X}" ExecutableName="s.exe" Version="1.2.3"><Arp DisplayName="CyberGuard &amp; Agent" DisplayVersion="1.2.3" /></Registration></BurnManifest>`;

test("the manifest's registered version and its payloads are read", () => {
  const manifest = parseManifest(MANIFEST);
  assert.deepEqual(
    manifest.registrations.map((r) => r.version),
    ["1.2.3"],
  );
  assert.deepEqual(
    manifest.payloads.map((p) => [p.id, p.filePath, p.sourcePath, p.container ?? null]),
    [
      ["u", "thm.xml", "u0", null],
      ["Ba", "wixstdba.exe", "u3", null],
      ["Preflight", "preflight\\cg-setup.exe", "a0", "WixAttachedContainer"],
      ["Agent", "cyberguard-agent-1.2.3-x64.msi", "a1", "WixAttachedContainer"],
      ["Purge", "purge\\cg-setup.exe", "a2", "WixAttachedContainer"],
      ["Configure", "configure\\cg-setup.exe", "a3", "WixAttachedContainer"],
    ],
  );
  assert.deepEqual(registeredVersionProblems(manifest, "1.2.3"), []);
  assert.match(registeredVersionProblems(manifest, "1.2.4")[0] ?? "", /registers 1\.2\.3/);
  assert.match(registeredVersionProblems(parseManifest(MANIFEST.replace(/<Registration[^]*<\/Registration>/, "")), "1.2.3")[0] ?? "", /Registration/);
  const twice = MANIFEST.replace("</BurnManifest>", '<Registration Version="1.2.3" /></BurnManifest>');
  assert.match(registeredVersionProblems(parseManifest(twice), "1.2.3")[0] ?? "", /2 Registration/);
});

// The setup carries three cg-setup.exe payloads, preflight's, the purge's and configure's (SPEC-024
// Amendment 2026-11-15, point 2), and each is compared on its own.
test("the payloads the setup carries are compared with the MSI and cg-setup.exe by their bytes", () => {
  const manifest = parseManifest(MANIFEST);
  const all = { Preflight: "s", Agent: "m", Purge: "s", Configure: "s" };
  let digests = { ...all };
  const digest = (p) => digests[p.id];
  assert.deepEqual(payloadProblems(manifest, digest, { msi: "m", setupExe: "s" }), { msi: [], setupExe: [] });
  const msiOther = payloadProblems(manifest, digest, { msi: "M", setupExe: "s" });
  assert.match(msiOther.msi[0] ?? "", /cyberguard-agent-1\.2\.3-x64\.msi.*not the MSI/);
  assert.deepEqual(msiOther.setupExe, []);
  for (const [id, folder] of [["Preflight", "preflight"], ["Purge", "purge"], ["Configure", "configure"]]) {
    digests = { ...all, [id]: "S" };
    const setupOther = payloadProblems(manifest, digest, { msi: "m", setupExe: "s" });
    assert.deepEqual(setupOther.msi, [], id);
    assert.equal(setupOther.setupExe.length, 1, id);
    assert.match(setupOther.setupExe[0], new RegExp(`^the payload ${folder}\\\\cg-setup\\.exe is not cg-setup\\.exe$`), id);
    digests = { ...all, [id]: undefined };
    assert.deepEqual(
      payloadProblems(manifest, digest, { msi: "m", setupExe: "s" }).setupExe,
      [`the payload ${folder}\\cg-setup.exe was not extracted`],
      id,
    );
  }
  digests = { ...all, Agent: undefined };
  assert.match(payloadProblems(manifest, digest, { msi: "m", setupExe: "s" }).msi.join(), /not extracted/);
  const noSetup = parseManifest(MANIFEST.replace(/<Payload Id="(Preflight|Purge|Configure)"[^>]*\/>/g, ""));
  assert.match(payloadProblems(noSetup, digest, { msi: "m", setupExe: "s" }).setupExe.join(), /no cg-setup\.exe/);
  const twoMsis = parseManifest(MANIFEST.replace("</BurnManifest>", '<Payload Id="X" FilePath="x.msi" SourcePath="a4" Container="WixAttachedContainer" /></BurnManifest>'));
  assert.match(payloadProblems(twoMsis, () => "m", { msi: "m", setupExe: "s" }).msi.join(), /2 MSI payloads/);
});

// --- The Amendment 2026-12-05 (third): the checks beyond point 2, on values made for them -----

test("the checks of the Amendment 2026-12-05 (third) are check lines, and the UX's six payloads and the engine's entry are named", () => {
  for (const name of [
    "agent string tables",
    "cg-setup.exe string tables",
    "msi embedded ui and chainer",
    "setup string tables",
    "setup container",
    "setup ux",
    "setup engine",
    // SPEC-029 §Data contracts §1 and notices_ac_002.
    "msi notices payload",
    "notices file",
  ]) {
    assert.ok(CHECKS.includes(name), name);
  }
  assert.equal(new Set(CHECKS).size, CHECKS.length);
  assert.deepEqual([...UX_PAYLOADS].sort(), ["BootstrapperApplicationData.xml", "BootstrapperExtensionData.xml", "logo.png", "thm.wxl", "thm.xml", "wixstdba.exe"]);
  assert.equal(BURN_ENTRY, "tools/net8.0/any/x64/burn.exe");
  assert.equal(EXTENSION_ENTRY, "wixext7/WixToolset.BootstrapperApplications.wixext.dll");
});

// SPEC-029 §Data contracts §1 and the Risks' "its size is a check line of the build": the notices
// asset is the file of the release's version, UTF-8 with LF line endings, under 1 MiB.
test("the notices file is UTF-8 with LF line endings, of the release's version, under 1 MiB", () => {
  const header = "CyberGuard 1.2.3: third-party notices for the Windows binaries\n\nThe rest.\n";
  assert.deepEqual(noticesFileProblems(Buffer.from(header), "1.2.3"), []);
  assert.match(noticesFileProblems(Buffer.from(header), "1.2.4").join(), /^the notices do not start with "CyberGuard 1\.2\.4: third-party notices for the Windows binaries"/);
  assert.match(noticesFileProblems(Buffer.from(header.replaceAll("\n", "\r\n")), "1.2.3").join(), /the notices have CR line endings/);
  assert.match(noticesFileProblems(Buffer.concat([Buffer.from(header), Buffer.from([0xff])]), "1.2.3").join(), /the notices are not valid UTF-8/);
  assert.match(noticesFileProblems(Buffer.concat([Buffer.from(header), Buffer.alloc(1024 * 1024, 0x61)]), "1.2.3").join(), /^the notices are \d+ bytes, past 1 MiB$/);
});

// Point 1: one string table in each version resource.
test("a version resource holds exactly one string table", () => {
  assert.deepEqual(stringTableProblems({ tables: ["040904B0"] }), []);
  assert.deepEqual(stringTableProblems({ tables: ["040904B0", "040904E4"] }), ["the version resource holds 2 string tables (040904B0, 040904E4), not one"]);
  assert.deepEqual(stringTableProblems({ tables: ["040904B0", "040904B0"] }), ["the version resource holds 2 string tables (040904B0, 040904B0), not one"]);
  assert.deepEqual(stringTableProblems({ tables: [] }), ["the version resource holds 0 string tables, not one"]);
});

// Point 2: no embedded UI and no embedded chainer, or their tables empty.
test("the MSI has no MsiEmbeddedUI or MsiEmbeddedChainer row", () => {
  assert.deepEqual(msiEmbeddedProblems(MSI), []);
  assert.deepEqual(msiEmbeddedProblems({ ...MSI, tables: [...MSI.tables, "MsiEmbeddedUI", "MsiEmbeddedChainer"] }), []);
  assert.deepEqual(msiEmbeddedProblems({ ...MSI, embeddedUi: ["Ui"] }), ["the MsiEmbeddedUI table holds Ui"]);
  assert.deepEqual(msiEmbeddedProblems({ ...MSI, embeddedChainers: ["A", "B"] }), ["the MsiEmbeddedChainer table holds A, B"]);
});

// The manifest as Burn's binder writes it: the UX's six payloads, then the attached container and
// the four package payloads embedded in it.
const UX_ELEMENT =
  '<UX PrimaryPayloadId="Ba"><Payload Id="t" FilePath="thm.xml" SourcePath="u0" /><Payload Id="l" FilePath="thm.wxl" SourcePath="u1" /><Payload Id="g" FilePath="logo.png" SourcePath="u2" /><Payload Id="Ba" FilePath="wixstdba.exe" SourcePath="u3" /><Payload Id="d" FilePath="BootstrapperApplicationData.xml" SourcePath="u4" /><Payload Id="e" FilePath="BootstrapperExtensionData.xml" SourcePath="u5" /></UX>';
const FULL = MANIFEST.replace(/<UX[^]*<\/UX>/, UX_ELEMENT);
const PURGE = '<Payload Id="Purge" FilePath="purge\\cg-setup.exe" Packaging="embedded" SourcePath="a2" Container="WixAttachedContainer" />';

test("the manifest's reader keeps the UX's payloads apart and reads the containers, comments and entities aside", () => {
  const manifest = parseManifest(FULL);
  assert.deepEqual(
    manifest.payloads.filter((p) => p.ux).map((p) => p.filePath),
    ["thm.xml", "thm.wxl", "logo.png", "wixstdba.exe", "BootstrapperApplicationData.xml", "BootstrapperExtensionData.xml"],
  );
  assert.deepEqual(
    manifest.payloads.filter((p) => !p.ux).map((p) => [p.id, p.packaging, p.container]),
    [
      ["Preflight", "embedded", "WixAttachedContainer"],
      ["Agent", "embedded", "WixAttachedContainer"],
      ["Purge", "embedded", "WixAttachedContainer"],
      ["Configure", "embedded", "WixAttachedContainer"],
    ],
  );
  assert.deepEqual(manifest.containers, [{ id: "WixAttachedContainer", attached: "yes", filePath: "s.exe", downloadUrl: undefined }]);
  assert.deepEqual(manifest.ux, [{ primaryPayloadId: "Ba" }]);
  // A payload inside a comment is no payload, as Burn reads the manifest.
  const commented = parseManifest(FULL.replace("</BurnManifest>", '<!-- <Payload Id="X" FilePath="x.dll" /> --></BurnManifest>'));
  assert.equal(commented.payloads.length, manifest.payloads.length);
  // A numeric character reference is read as its character.
  assert.equal(parseManifest(FULL.replace('FilePath="s.exe"', 'FilePath="s&#46;exe"')).containers[0].filePath, "s.exe");
  // What the reader cannot read faithfully, it refuses.
  assert.throws(() => parseManifest(FULL.replace("</UX>", "")), /not closed|does not close/);
  assert.throws(() => parseManifest(FULL.replace("<Payload Id=\"Agent\"", "<burn:Payload Id=\"Agent\"")), /prefix/);
  assert.throws(() => parseManifest(FULL.replace('Id="Agent"', 'Id="Agent" Id="Other"')), /twice/);
  assert.throws(() => parseManifest(FULL.replace("&amp;", "&nbsp;")), /entity/);
});

// Point 3: one attached container; every payload outside the UX embedded in it, the MSI or a
// cg-setup.exe; no DownloadUrl.
test("the setup's payloads outside the UX are embedded in its one attached container, with no DownloadUrl", () => {
  assert.deepEqual(containerProblems(parseManifest(FULL)), []);
  const cases = [
    [
      "an external payload",
      FULL.replace(PURGE, '<Payload Id="Purge" FilePath="purge\\cg-setup.exe" Packaging="external" SourcePath="purge\\cg-setup.exe" />'),
      /^the payload purge\\cg-setup\.exe is not embedded in the attached container$/,
    ],
    ["a payload in no container", FULL.replace(PURGE, '<Payload Id="Purge" FilePath="purge\\cg-setup.exe" SourcePath="a2" />'), /purge\\cg-setup\.exe is not embedded/],
    ["a payload with a DownloadUrl", FULL.replace(PURGE, PURGE.replace(" />", ' DownloadUrl="https://example.invalid/{2}" />')), /^the payload purge\\cg-setup\.exe has a DownloadUrl$/],
    ["a container with a DownloadUrl", FULL.replace('Attached="yes" />', 'Attached="yes" DownloadUrl="https://example.invalid/c" />'), /^the container WixAttachedContainer has a DownloadUrl$/],
    [
      "a second container",
      FULL.replace("</BurnManifest>", '<Container Id="Other" FilePath="other.cab" Attached="no" /></BurnManifest>'),
      /^the manifest has 2 containers, not one$/,
    ],
    ["a detached container", FULL.replace('Attached="yes"', 'Attached="no"'), /^the container WixAttachedContainer is not attached$/],
    [
      "a payload that is neither the MSI nor cg-setup.exe",
      FULL.replace("</BurnManifest>", '<Payload Id="X" FilePath="helper.dll" Packaging="embedded" SourcePath="a4" Container="WixAttachedContainer" /></BurnManifest>'),
      /^the payload helper\.dll is neither the MSI nor a cg-setup\.exe$/,
    ],
    ["a UX payload with a DownloadUrl", FULL.replace('SourcePath="u2" />', 'SourcePath="u2" DownloadUrl="https://example.invalid/logo" />'), /^the payload logo\.png has a DownloadUrl$/],
  ];
  for (const [name, xml, expected] of cases) {
    const problems = containerProblems(parseManifest(xml));
    assert.ok(problems.some((p) => expected.test(p)), `${name}: ${JSON.stringify(problems)}`);
  }
  assert.deepEqual(containerProblems(parseManifest(FULL.replace(/<Container[^>]*\/>/, ""))).slice(0, 1), ["the manifest has 0 containers, not one"]);
});

// Point 3: the payload comparisons read every payload, not only those with a container.
test("the payload comparisons read every payload, a second MSI or a cg-setup.exe outside the container among them", () => {
  const digests = { Preflight: "s", Agent: "m", Purge: "s", Configure: "s", X: "m" };
  const digest = (p) => digests[p.id];
  const externalMsi = parseManifest(FULL.replace("</BurnManifest>", '<Payload Id="X" FilePath="second.msi" Packaging="external" SourcePath="second.msi" /></BurnManifest>'));
  assert.deepEqual(payloadProblems(externalMsi, digest, { msi: "m", setupExe: "s" }).msi, ["the setup carries 2 MSI payloads, not one"]);
  const externalSetup = parseManifest(FULL.replace(PURGE, '<Payload Id="Purge" FilePath="purge\\cg-setup.exe" Packaging="external" SourcePath="purge\\cg-setup.exe" />'));
  const outside = (p) => (p.container ? digests[p.id] : undefined);
  assert.deepEqual(payloadProblems(externalSetup, outside, { msi: "m", setupExe: "s" }).setupExe, ["the payload purge\\cg-setup.exe was not extracted"]);
});

const UX_BYTES = {
  "wixstdba.exe": Buffer.from("the pinned x64 wixstdba.exe"),
  "logo.png": Buffer.from("the pinned logo.png"),
  "thm.xml": Buffer.from("<Theme />"),
  "thm.wxl": Buffer.from("<WixLocalization />"),
};
const extracted =
  (over = {}) =>
  (p) =>
    ({ ...UX_BYTES, "BootstrapperApplicationData.xml": Buffer.from("data"), "BootstrapperExtensionData.xml": Buffer.from("data"), ...over })[p.filePath];

// Point 4: the UX closed to its six payloads, its bootstrapper application and logo the pinned
// extension's, its theme the repository's.
test("the UX carries its six payloads alone, wixstdba.exe primary, each compared by its bytes", () => {
  assert.deepEqual(uxProblems(parseManifest(FULL), extracted(), UX_BYTES), []);
  const cases = [
    ["a seventh UX payload", parseManifest(FULL.replace("</UX>", '<Payload Id="x" FilePath="helper.dll" SourcePath="u6" /></UX>')), extracted(), /^the UX carries helper\.dll beside its six payloads$/],
    ["a UX payload missing", parseManifest(FULL.replace('<Payload Id="g" FilePath="logo.png" SourcePath="u2" />', "")), extracted(), /^the UX lacks logo\.png$/],
    ["a UX payload twice", parseManifest(FULL.replace("</UX>", '<Payload Id="g2" FilePath="logo.png" SourcePath="u6" /></UX>')), extracted(), /^the UX carries logo\.png twice$/],
    ["another primary payload", parseManifest(FULL.replace('PrimaryPayloadId="Ba"', 'PrimaryPayloadId="t"')), extracted(), /^the UX's primary payload is thm\.xml, not wixstdba\.exe$/],
    ["a primary payload that is not there", parseManifest(FULL.replace('PrimaryPayloadId="Ba"', 'PrimaryPayloadId="none"')), extracted(), /^the UX's primary payload is \(none\), not wixstdba\.exe$/],
    ["the theme changed", parseManifest(FULL), extracted({ "thm.xml": Buffer.from("<Theme changed />") }), /^the UX payload thm\.xml is not the repository's CyberGuardTheme\.xml$/],
    ["the localization changed", parseManifest(FULL), extracted({ "thm.wxl": Buffer.from("other") }), /^the UX payload thm\.wxl is not the repository's CyberGuardTheme\.wxl$/],
    ["logo.png changed", parseManifest(FULL), extracted({ "logo.png": Buffer.from("another logo") }), /^the UX payload logo\.png is not the pinned extension's logo\.png$/],
    ["wixstdba.exe changed", parseManifest(FULL), extracted({ "wixstdba.exe": Buffer.from("MZ another") }), /^the UX payload wixstdba\.exe is not the pinned extension's x64 wixstdba\.exe$/],
    ["a UX payload not extracted", parseManifest(FULL), extracted({ "thm.wxl": undefined }), /^the UX payload thm\.wxl was not extracted$/],
    ["two UX elements", parseManifest(FULL.replace("</BurnManifest>", '<UX PrimaryPayloadId="q" /></BurnManifest>')), extracted(), /^the manifest has 2 UX elements, not one$/],
  ];
  for (const [name, manifest, read, expected] of cases) {
    const problems = uxProblems(manifest, read, UX_BYTES);
    assert.ok(problems.some((p) => expected.test(p)), `${name}: ${JSON.stringify(problems)}`);
  }
});

// The zip reader the pinned packages and the extension's library are read with (point 6).
test("the zip reader reads stored and deflated entries, checking each one's size and CRC-32", () => {
  const files = [
    { name: "a.txt", bytes: Buffer.from("stored\n"), method: 0 },
    { name: "dir/b.bin", bytes: Buffer.alloc(5000, 7) },
    { name: "empty", bytes: Buffer.alloc(0) },
  ];
  const archive = readZip(zip(files));
  assert.deepEqual(archive.names, ["a.txt", "dir/b.bin", "empty"]);
  for (const f of files) assert.deepEqual(archive.read(f.name), f.bytes, f.name);
  assert.throws(() => archive.read("c.txt"), /has no c\.txt/);
  assert.throws(() => readZip(zip(files, { crcOf: () => 1 })).read("a.txt"), /a\.txt fails its CRC-32/);
  // A byte of a stored entry's data changed.
  const damaged = zip(files);
  damaged[30 + "a.txt".length] ^= 0xff;
  assert.throws(() => readZip(damaged).read("a.txt"), /CRC-32/);
});

test("the zip reader refuses what it cannot read faithfully", () => {
  const files = [{ name: "a.txt", bytes: Buffer.from("a") }];
  const good = zip(files);
  assert.throws(() => readZip(Buffer.concat([good, Buffer.from("x")])), /end of central directory/);
  assert.throws(() => readZip(Buffer.from("not a zip archive at all, longer than its end record")), /end of central directory/);
  assert.throws(() => readZip(zip([{ name: "a", bytes: Buffer.from("x"), flags: 1 }])), /a is encrypted/);
  assert.throws(() => readZip(zip([{ name: "a", bytes: Buffer.from("x") }, { name: "a", bytes: Buffer.from("y") }])), /a is in the archive twice/);
  assert.throws(() => readZip(zip([{ name: "a", bytes: Buffer.from("x"), method: 12 }])), /method 12/);
  const zip64 = Buffer.from(good);
  zip64.writeUInt16LE(0xffff, zip64.length - 22 + 10);
  assert.throws(() => readZip(zip64), /ZIP64/);
  const disks = Buffer.from(good);
  disks.writeUInt16LE(1, disks.length - 22 + 4);
  assert.throws(() => readZip(disks), /disk/);
});

// The library the extension embeds: a zip archive among its .NET manifest resources (point 4).
test("the extension's library is the one zip archive among its DLL's manifest resources", () => {
  const library = zip([{ name: "wix-ir/logo.png", bytes: Buffer.from("png") }]);
  const text = { name: ".text", va: 0x2000, bytes: Buffer.alloc(16) };
  const dll = peImage({ machine: 0x14c, sections: [text], resources: [Buffer.from("a resource that is not a zip"), library] });
  const resources = readManagedResources(dll);
  assert.equal(resources.length, 2);
  assert.deepEqual(resources[1], library);
  assert.deepEqual(readBootstrapperLibrary(dll).names, ["wix-ir/logo.png"]);
  assert.throws(() => readBootstrapperLibrary(peImage({ sections: [text], resources: [Buffer.from("no zip")] })), /holds 0 zip archives, not one/);
  assert.throws(() => readBootstrapperLibrary(peImage({ sections: [text], resources: [library, library] })), /holds 2 zip archives, not one/);
  assert.throws(() => readManagedResources(peImage({ sections: [text] })), /no CLI header/);
});

const fakePe = (machine) => peImage({ machine, sections: [{ name: ".text", va: 0x1000, bytes: Buffer.from([machine & 0xff, machine >> 8]) }] });

test("the library's x64 wixstdba.exe is the one x64 image among its wixstdba.exe entries", () => {
  const entries = [
    ["wix-ir/wixstdba.exe", 0xaa64],
    ["wix-ir/wixprqba.exe-1", 0x8664],
    ["wix-ir/wixstdba.exe-1", 0x8664],
    ["wix-ir/wixstdba.exe-2", 0x14c],
  ];
  const library = (list) => readZip(zip(list.map(([name, machine]) => ({ name, bytes: fakePe(machine) }))));
  assert.deepEqual(x64Wixstdba(library(entries)), fakePe(0x8664));
  assert.throws(() => x64Wixstdba(library(entries.filter(([n]) => n !== "wix-ir/wixstdba.exe-1"))), /holds 0 x64 wixstdba\.exe, not one/);
  assert.throws(() => x64Wixstdba(library([...entries, ["wix-ir/wixstdba.exe-3", 0x8664]])), /holds 2 x64 wixstdba\.exe, not one/);
  // A wixstdba.exe that is not a PE image is not the x64 one.
  const notPe = readZip(zip([{ name: "wix-ir/wixstdba.exe-1", bytes: Buffer.from("not an image") }]));
  assert.throws(() => x64Wixstdba(notPe), /holds 0 x64 wixstdba\.exe/);
});

// Point 5: the setup's engine against burn.exe, on images made for the test.
const ENGINE_SECTIONS = [
  { name: ".text", va: 0x1000, bytes: Buffer.from("the engine's code"), characteristics: 0x60000020 },
  { name: ".rdata", va: 0x2000, bytes: Buffer.from("its read-only data") },
  { name: ".wixburn", va: 0x3000, bytes: Buffer.from("burn.exe's own bundle data") },
  { name: ".rsrc", va: 0x4000, bytes: Buffer.from("burn.exe's resources") },
  { name: ".reloc", va: 0x5000, bytes: Buffer.from("its relocations"), characteristics: 0x42000040 },
];
const ENGINE_DIRECTORIES = { 1: [0x2000, 8], 2: [0x4000, 20], 5: [0x5000, 15] };
const engine = ({ sections = ENGINE_SECTIONS, directories = ENGINE_DIRECTORIES, entryPoint = 0x1004 } = {}) => peImage({ sections, directories, entryPoint });
const withSection = (name, change) => ENGINE_SECTIONS.map((s) => (s.name === name ? { ...s, ...change } : s));

test("the PE reader reads the section table, the entry point and the data directories", () => {
  const layout = readPeLayout(engine());
  assert.equal(layout.machine, 0x8664);
  assert.equal(layout.entryPoint, 0x1004);
  assert.deepEqual(
    layout.sections.map((s) => [s.name, s.va, s.virtualSize, s.rawSize, s.characteristics]),
    ENGINE_SECTIONS.map((s) => [s.name, s.va, s.bytes.length, 0x200, s.characteristics ?? 0x40000040]),
  );
  assert.deepEqual(layout.directories[2], { rva: 0x4000, size: 20 });
  assert.equal(layout.directories.length, 16);
});

test("the engine is burn.exe's but for .wixburn, .rsrc and what follows .rsrc", () => {
  const burn = engine();
  assert.deepEqual(engineProblems(engine(), burn), []);
  // The setup's own data and resources, larger resources moving .reloc and its directory.
  const own = engine({
    sections: withSection(".wixburn", { bytes: Buffer.from("the bundle's data") })
      .map((s) => (s.name === ".rsrc" ? { ...s, bytes: Buffer.alloc(0x1200, 1) } : s))
      .map((s) => (s.name === ".reloc" ? { ...s, va: 0x6000 } : s)),
    directories: { ...ENGINE_DIRECTORIES, 2: [0x4000, 0x1200], 5: [0x6000, 15] },
  });
  assert.deepEqual(engineProblems(own, burn), []);

  const text = Buffer.from(ENGINE_SECTIONS[0].bytes);
  text[3] ^= 1;
  const cases = [
    ["one byte of .text changed", engine({ sections: withSection(".text", { bytes: text }) }), /^\.text is not byte-identical to burn\.exe's$/],
    ["another .reloc", engine({ sections: withSection(".reloc", { bytes: Buffer.from("other relocation") }) }), /^\.reloc is not byte-identical to burn\.exe's$/],
    ["a longer .rdata", engine({ sections: withSection(".rdata", { bytes: Buffer.alloc(0x300, 2) }) }), /^\.rdata has 1024 raw bytes, not burn\.exe's 512$/],
    ["another virtual size", engine({ sections: withSection(".rdata", { virtualSize: 0x100 }) }), /^\.rdata's virtual size is 0x100, not burn\.exe's 0x12$/],
    ["writable code", engine({ sections: withSection(".text", { characteristics: 0xe0000020 }) }), /^\.text's characteristics are 0xe0000020, not burn\.exe's 0x60000020$/],
    ["another entry point", engine({ entryPoint: 0x1008 }), /^the entry point is 0x1008, not burn\.exe's 0x1004$/],
    ["a section added", engine({ sections: [...ENGINE_SECTIONS.slice(0, 2), { name: ".extra", va: 0x2800, bytes: Buffer.from("x") }, ...ENGINE_SECTIONS.slice(2)] }), /^the setup's sections are \.text, \.rdata, \.extra/],
    ["another .wixburn address", engine({ sections: withSection(".wixburn", { va: 0x3800 }) }), /^\.wixburn is at 0x3800, not burn\.exe's 0x3000$/],
    ["another import directory", engine({ directories: { ...ENGINE_DIRECTORIES, 1: [0x2004, 8] } }), /^data directory 1 is 0x2004\/8, not burn\.exe's 0x2000\/8$/],
    ["a TLS directory", engine({ directories: { ...ENGINE_DIRECTORIES, 9: [0x2008, 40] } }), /^data directory 9 is 0x2008\/40, not burn\.exe's 0x0\/0$/],
    ["a security directory", engine({ directories: { ...ENGINE_DIRECTORIES, 4: [0x9000, 512] } }), /^data directory 4 is 0x9000\/512, not burn\.exe's 0x0\/0$/],
    ["the resource directory moved before .rsrc", engine({ directories: { ...ENGINE_DIRECTORIES, 2: [0x2000, 20] } }), /^data directory 2 is 0x2000\/20/],
  ];
  for (const [name, setup, expected] of cases) {
    const problems = engineProblems(setup, burn);
    assert.ok(problems.some((p) => expected.test(p)), `${name}: ${JSON.stringify(problems)}`);
  }
});

// Point 6: the pinned packages, from the default folder, by their pinned bytes.
const PINS = JSON.parse(readFileSync(join(REPO, "deploy", "windows", "pins", "pins.json"), "utf8"));

test("the pinned packages are read from the default nuget folder, whatever NUGET_PACKAGES says", () => {
  const saved = process.env.NUGET_PACKAGES;
  process.env.NUGET_PACKAGES = join(tmpdir(), "elsewhere");
  try {
    assert.equal(defaultPackagesFolder(), join(homedir(), ".nuget", "packages"));
  } finally {
    if (saved === undefined) delete process.env.NUGET_PACKAGES;
    else process.env.NUGET_PACKAGES = saved;
  }
});

test("a pinned package missing from the folder, or not its pinned bytes, is refused", () =>
  withTemp((dir) => {
    assert.throws(() => readPinnedPackage("wix", dir), new RegExp(`^Error: wix ${PINS.wixRelease.replaceAll(".", "\\.")} is not found at `));
    const file = join(dir, "wix", PINS.wixRelease, `wix.${PINS.wixRelease}.nupkg`);
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, zip([{ name: BURN_ENTRY, bytes: Buffer.from("not the pinned package") }]));
    assert.throws(() => readPinnedPackage("wix", dir), /is not the pinned package: its SHA-512 is /);
    assert.throws(() => readPinnedPackage("WixToolset.Unpinned", dir), /pins\.json does not pin WixToolset\.Unpinned/);
  }));

/** A test of the pinned packages in the default nuget folder: it skips when they are not restored there, or fails if they must be. */
function pinnedTest(name, fn) {
  const folder = defaultPackagesFolder();
  const missing = ["wix", "WixToolset.BootstrapperApplications.wixext"].filter((id) => {
    const lower = id.toLowerCase();
    return !existsSync(join(folder, lower, PINS.wixRelease, `${lower}.${PINS.wixRelease}.nupkg`));
  });
  const skip = missing.length > 0 && !REQUIRE ? `${missing.join(", ")} not restored in ${folder}` : false;
  test(name, { skip }, () => {
    assert.deepEqual(missing, [], `CG_REQUIRE_RELEASE_FILES=1 and ${missing.join(", ")} not restored in ${folder}`);
    return fn(folder);
  });
}

pinnedTest("the pinned extension's library holds an x64 wixstdba.exe and logo.png, and the pinned wix an x64 burn.exe", (folder) => {
  const library = readBootstrapperLibrary(readPinnedPackage("WixToolset.BootstrapperApplications.wixext", folder).read(EXTENSION_ENTRY));
  assert.equal(readPeLayout(x64Wixstdba(library)).machine, 0x8664);
  assert.ok(library.read("wix-ir/logo.png").length > 0);
  const burn = readPeLayout(readPinnedPackage("wix", folder).read(BURN_ENTRY));
  assert.equal(burn.machine, 0x8664);
  assert.deepEqual(
    burn.sections.map((s) => s.name),
    [".text", ".rdata", ".data", ".pdata", ".didat", ".wixburn", ".fptable", ".rsrc", ".reloc"],
  );
});

// --- The readers on the binaries a build made, and copies changed for the test -------------

/** The bytes of a resource, by type, with their file offset. */
function resource(buf, type) {
  const found = readResources(buf).filter((r) => r.type === type);
  assert.equal(found.length, 1, `one resource of type ${type}`);
  return found[0];
}

/** Writes `text` as UTF-16 over the value that follows the version resource's `key` string. */
function patchVersionString(buf, key, from, to) {
  assert.equal(from.length, to.length);
  const r = resource(buf, 16);
  const region = buf.subarray(r.offset, r.offset + r.size);
  const at = region.indexOf(Buffer.from(`${key}\0`, "utf16le"));
  assert.ok(at >= 0, `the version resource holds ${key}`);
  const value = region.indexOf(Buffer.from(from, "utf16le"), at);
  assert.ok(value >= 0, `${key}'s value holds ${from}`);
  Buffer.from(to, "utf16le").copy(region, value);
}

releaseTest("the agent's imports, version resource and message table are read from its executable", ["CG_TEST_AGENT_EXE"], (exe) => {
  const buf = readFileSync(exe);
  const names = readImports(buf).map((n) => n.toLowerCase());
  assert.ok(names.includes("kernel32.dll"), `the import table was read: ${names}`);
  assert.deepEqual(foreignImports(names), []);
  assert.deepEqual(importProblems(names), []);
  assert.deepEqual(readMessageIds(buf), [1000, 1001, 1002, 1003]);
  const info = readVersionInfo(buf);
  assert.deepEqual(info.fileVersion, [...VERSION.split(".").map(Number), 0]);
  assert.deepEqual(info.productVersion, [...VERSION.split(".").map(Number), 0]);
  assert.equal(info.strings.FileVersion, VERSION);
  assert.equal(info.strings.ProductVersion, VERSION);
  assert.equal(info.fileFlags & 0x2, 0);
  assert.deepEqual(agentVersionProblems(info, VERSION), []);
});

releaseTest("a foreign import in a copy of the agent's executable fails the imports check", ["CG_TEST_AGENT_EXE"], (exe) => {
  const buf = Buffer.from(readFileSync(exe));
  const entry = readImportEntries(buf).find((e) => e.name.length >= "foreign.dll".length);
  assert.ok(entry, "an import name long enough to overwrite");
  buf.fill(0, entry.offset, entry.offset + entry.name.length);
  buf.write("foreign.dll", entry.offset, "latin1");
  assert.ok(readImports(buf).includes("foreign.dll"));
  assert.match(importProblems(readImports(buf)).join(), /foreign\.dll/);
});

releaseTest("another message entry in a copy of the agent's executable fails the message check", ["CG_TEST_AGENT_EXE"], (exe) => {
  const original = readFileSync(exe);
  const table = resource(original, 11);
  const blocks = original.readUInt32LE(table.offset);
  for (const [field, from, to] of [
    [0, 1000, 999],
    [4, 1003, 1004],
  ]) {
    const buf = Buffer.from(original);
    let patched = false;
    for (let i = 0; i < blocks; i += 1) {
      const at = table.offset + 4 + i * 12 + field;
      if (buf.readUInt32LE(at) === from) {
        buf.writeUInt32LE(to, at);
        patched = true;
      }
    }
    assert.ok(patched, `a block ${field === 0 ? "starts" : "ends"} at ${from}`);
    assert.ok(readMessageIds(buf).includes(to));
    assert.match(messageIdProblems(readMessageIds(buf)).join(), new RegExp(String(to)));
  }
});

releaseTest("the pre-release flag or another version string in a copy of the agent fails its version check", ["CG_TEST_AGENT_EXE"], (exe) => {
  const original = readFileSync(exe);
  const flagged = Buffer.from(original);
  const { fixedOffset, fileFlags } = readVersionInfo(flagged);
  flagged.writeUInt32LE(fileFlags | 0x2, fixedOffset + 28);
  assert.equal(readVersionInfo(flagged).fileFlags & 0x2, 0x2);
  assert.match(agentVersionProblems(readVersionInfo(flagged), VERSION).join(), /pre-release/);

  const other = VERSION.replace(/\d$/, (d) => String((Number(d) + 1) % 10));
  for (const key of ["FileVersion", "ProductVersion"]) {
    const buf = Buffer.from(original);
    patchVersionString(buf, key, VERSION, other);
    assert.equal(readVersionInfo(buf).strings[key], other);
    assert.match(agentVersionProblems(readVersionInfo(buf), VERSION).join(), new RegExp(`${key} "${other.replaceAll(".", "\\.")}"`));
  }
});

releaseTest("cg-setup.exe's version resource is read, and a copy with another version or the flag fails", ["CG_TEST_SETUP_EXE"], (exe) => {
  const original = readFileSync(exe);
  const info = readVersionInfo(original);
  assert.equal(info.strings.ProductVersion, VERSION);
  assert.deepEqual(setupExeVersionProblems(info, VERSION), []);
  const flagged = Buffer.from(original);
  flagged.writeUInt32LE(info.fileFlags | 0x2, info.fixedOffset + 28);
  assert.match(setupExeVersionProblems(readVersionInfo(flagged), VERSION).join(), /pre-release/);
  const other = Buffer.from(original);
  patchVersionString(other, "ProductVersion", VERSION, VERSION.replace(/\d$/, (d) => String((Number(d) + 1) % 10)));
  assert.match(setupExeVersionProblems(readVersionInfo(other), VERSION).join(), /ProductVersion/);
});

releaseTest("cg-setup.exe's imports are read from its executable, and a copy with a foreign import fails", ["CG_TEST_SETUP_EXE"], (exe) => {
  const setup = { allowed: SETUP_SYSTEM_DLLS, file: "cg-setup.exe" };
  const original = readFileSync(exe);
  const names = readImports(original).map((n) => n.toLowerCase());
  assert.ok(names.includes("kernel32.dll") && names.includes("user32.dll"), `the import table was read: ${names}`);
  assert.deepEqual(importProblems(names, setup), []);
  const buf = Buffer.from(original);
  const entry = readImportEntries(buf).find((e) => e.name.length >= "foreign.dll".length);
  assert.ok(entry, "an import name long enough to overwrite");
  buf.fill(0, entry.offset, entry.offset + entry.name.length);
  buf.write("foreign.dll", entry.offset, "latin1");
  assert.match(importProblems(readImports(buf), setup).join(), /^cg-setup\.exe needs a DLL the endpoint may not have: foreign\.dll$/);
  assert.match(setupAssetProblems(buf, original).join(), /not byte-identical/);
});

releaseTest("the setup's version resource is read: its ProductVersion and its copyright, and a copy without WiX's line fails", ["CG_TEST_SETUP"], (setup) => {
  const original = readFileSync(setup);
  const info = readVersionInfo(original);
  assert.equal(info.strings.ProductVersion, VERSION);
  assert.deepEqual(setupVersionProblems(info, VERSION), []);
  assert.deepEqual(setupCopyrightProblems(info), [], info.strings.LegalCopyright);
  // The same resource with one letter of WiX's line changed, as a setup that dropped it.
  const changed = Buffer.from(original);
  const at = changed.indexOf(Buffer.from(".NET Foundation", "utf16le"));
  assert.ok(at > 0, "WiX's line is in the setup's file");
  changed.write("M", at + 2, "utf16le");
  assert.match(setupCopyrightProblems(readVersionInfo(changed)).join(), /lacks WiX's line/);
});

// The Amendment 2026-12-05 (third), point 1.
releaseTest(
  "each version resource built holds one string table, and a copy of each with a second fails",
  ["CG_TEST_AGENT_EXE", "CG_TEST_SETUP_EXE", "CG_TEST_SETUP"],
  (exe, setupExe, setup) => {
    // Each file, its first table's key, and point 2's check of its strings.
    for (const [file, first, point2] of [
      [exe, "040904B0", (info) => agentVersionProblems(info, VERSION)],
      [setupExe, "040904B0", (info) => setupExeVersionProblems(info, VERSION)],
      [setup, "04090000", (info) => [...setupVersionProblems(info, VERSION), ...setupCopyrightProblems(info)]],
    ]) {
      const built = readVersionInfo(readFileSync(file));
      assert.deepEqual(built.tables, [first], file);
      assert.deepEqual(stringTableProblems(built), [], file);
      const info = readVersionInfo(withSecondStringTable(readFileSync(file), { readResources, readVersionInfo }));
      assert.deepEqual(info.tables, [first, "040904E4"], file);
      // Point 2's strings are still the first table's, which pass.
      assert.deepEqual(point2(info), [], file);
      assert.deepEqual(stringTableProblems(info), [`the version resource holds 2 string tables (${first}, 040904E4), not one`], file);
    }
  },
);

// The Amendment 2026-12-05 (third), point 5, on the setup built and the pinned burn.exe.
releaseTest("the setup's engine is the pinned burn.exe's, and a copy with one byte of .text changed fails", ["CG_TEST_SETUP"], (setup) => {
  const burn = readPinnedPackage("wix", defaultPackagesFolder()).read(BURN_ENTRY);
  const original = readFileSync(setup);
  assert.deepEqual(engineProblems(original, burn), []);
  const copy = Buffer.from(original);
  copy[section(copy, ".text").raw + 0x100] ^= 1;
  assert.deepEqual(engineProblems(copy, burn), [".text is not byte-identical to burn.exe's"]);
});

releaseTest("the MSI's database is read, and a copy with a second file, a Binary table, a custom action, an embedded UI or chainer fails", ["CG_TEST_MSI"], (msi) => {
  const facts = readMsi(msi);
  assert.deepEqual(facts.productVersion, [VERSION]);
  assert.deepEqual(msiVersionProblems(facts, VERSION), []);
  assert.deepEqual(msiFileProblems(facts), []);
  assert.deepEqual(msiCustomActionProblems(facts), []);
  assert.deepEqual(msiEmbeddedProblems(facts), []);
  assert.ok(!facts.tables.includes("Binary") && facts.customActions.length === 0);
  assert.deepEqual([facts.embeddedUi, facts.embeddedChainers], [[], []]);
  withTemp((dir) => {
    // The Amendment 2026-12-05 (third), point 2: either table may be there, empty.
    const empty = join(dir, "empty-tables.msi");
    copyFileSync(msi, empty);
    changeMsi(empty, [EMBEDDED_UI[0], EMBEDDED_CHAINER[0]]);
    const emptyFacts = readMsi(empty);
    assert.ok(emptyFacts.tables.includes("MsiEmbeddedUI") && emptyFacts.tables.includes("MsiEmbeddedChainer"), JSON.stringify(emptyFacts.tables));
    assert.deepEqual(msiEmbeddedProblems(emptyFacts), []);
    const cases = [
      [
        "a third file",
        ["INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Attributes`, `Sequence`) VALUES ('extra', 'AgentExe', 'extra.dll', 1, 0, 3)"],
        msiFileProblems,
        /^the File table holds 3 files, not two:/,
      ],
      ["a Binary table", ["CREATE TABLE `Binary` (`Name` CHAR(72) NOT NULL, `Data` OBJECT NOT NULL PRIMARY KEY `Name`)"], msiCustomActionProblems, /Binary table/],
      [
        "a custom action",
        [
          "CREATE TABLE `CustomAction` (`Action` CHAR(72) NOT NULL, `Type` SHORT NOT NULL, `Source` CHAR(72), `Target` CHAR(255) PRIMARY KEY `Action`)",
          "INSERT INTO `CustomAction` (`Action`, `Type`, `Source`, `Target`) VALUES ('Injected', 34, 'AgentFolder', 'cmd.exe')",
        ],
        msiCustomActionProblems,
        /Injected/,
      ],
      ["an embedded UI", EMBEDDED_UI, msiEmbeddedProblems, /^the MsiEmbeddedUI table holds InjectedUI$/],
      ["an embedded chainer", EMBEDDED_CHAINER, msiEmbeddedProblems, /^the MsiEmbeddedChainer table holds InjectedChainer$/],
    ];
    for (const [name, statements, problems, expected] of cases) {
      const copy = join(dir, `${name.replaceAll(" ", "-")}.msi`);
      copyFileSync(msi, copy);
      changeMsi(copy, statements);
      assert.match(problems(readMsi(copy)).join(), expected, name);
    }
  });
});

releaseTest(
  "check reads every asset, reports each check once, and goes on past a failure",
  ["CG_TEST_AGENT_EXE", "CG_TEST_SETUP_EXE", "CG_TEST_MSI", "CG_TEST_SETUP", "CG_TEST_NOTICES"],
  (exe, setupExe, msi, setup, notices) =>
    withTemp((dir) => {
      // A changed message entry leaves the copy runnable, so its --version is still read.
      const changed = Buffer.from(readFileSync(exe));
      const table = resource(changed, 11);
      const blocks = changed.readUInt32LE(table.offset);
      for (let i = 0; i < blocks; i += 1) {
        if (changed.readUInt32LE(table.offset + 4 + i * 12) === 1000) changed.writeUInt32LE(999, table.offset + 4 + i * 12);
      }
      const copy = join(dir, "cg-agent.exe");
      writeFileSync(copy, changed);
      // The asset a copy of the cg-setup.exe built, as the release build makes it.
      const asset = join(dir, `cg-setup-${VERSION}-x86_64-pc-windows-msvc.exe`);
      copyFileSync(setupExe, asset);
      const args = ["--version", VERSION, "--msi", msi, "--setup", setup, "--setup-exe", setupExe, "--setup-asset", asset, "--notices", notices];
      const r = spawnSync(process.execPath, [SCRIPT, "check", "--exe", copy, ...args], { encoding: "utf8" });
      const lines = r.stdout.split(/\r?\n/).filter((l) => /^(PASS|FAIL) /.test(l));
      assert.deepEqual(
        lines.map((l) => /^(?:PASS|FAIL) ([^:]+)/.exec(l)[1]),
        [...CHECKS],
        r.stdout + r.stderr,
      );
      assert.equal(r.status, 1, r.stdout + r.stderr);
      assert.ok(lines.some((l) => l.startsWith("FAIL agent message table:") && l.includes("999")), r.stdout);
      // Its payload is no longer the MSI's file, and every check that reads another asset passes.
      assert.ok(lines.some((l) => l.startsWith("FAIL msi agent payload:")), r.stdout);
      for (const name of CHECKS.filter((c) => c !== "agent message table" && c !== "msi agent payload")) {
        assert.ok(lines.includes(`PASS ${name}`), `${name}: ${r.stdout}`);
      }
    }),
);

// The Amendment 2026-12-05 (third), point 6: the check reads the pinned packages from the default
// nuget folder, whatever NUGET_PACKAGES says, and from --packages when a run of the check alone
// names a folder; a package not found there fails the lines that read it.
releaseTest(
  "check reads the pinned packages from the default folder with NUGET_PACKAGES set, and from --packages when given",
  ["CG_TEST_AGENT_EXE", "CG_TEST_SETUP_EXE", "CG_TEST_MSI", "CG_TEST_SETUP", "CG_TEST_NOTICES"],
  (exe, setupExe, msi, setup, notices) =>
    withTemp((dir) => {
      const asset = join(dir, `cg-setup-${VERSION}-x86_64-pc-windows-msvc.exe`);
      copyFileSync(setupExe, asset);
      const empty = join(dir, "no-packages");
      mkdirSync(empty);
      const args = [SCRIPT, "check", "--version", VERSION, "--exe", exe, "--msi", msi, "--setup", setup, "--setup-exe", setupExe, "--setup-asset", asset, "--notices", notices];
      const lines = (r) => r.stdout.split(/\r?\n/).filter((l) => /^(PASS|FAIL) /.test(l));

      const set = spawnSync(process.execPath, args, { encoding: "utf8", env: { ...process.env, NUGET_PACKAGES: empty } });
      assert.equal(set.status, 0, set.stdout + set.stderr);
      assert.deepEqual(lines(set), CHECKS.map((c) => `PASS ${c}`), set.stdout);

      const named = spawnSync(process.execPath, [...args, "--packages", empty], { encoding: "utf8" });
      assert.equal(named.status, 1, named.stdout + named.stderr);
      const failed = lines(named).filter((l) => l.startsWith("FAIL "));
      assert.deepEqual(
        failed.map((l) => /^FAIL ([^:]+)/.exec(l)[1]),
        ["setup ux", "setup engine"],
        named.stdout,
      );
      for (const l of failed) assert.match(l, /is not found at /, l);
    }),
);

// SPEC-024 Amendment 2026-11-15, point 2: the setup a build made carries the chain's three
// cg-setup.exe payloads, each under its step's folder, and each is the cg-setup.exe built.
releaseTest(
  "the setup carries preflight's, the purge's and configure's cg-setup.exe",
  ["CG_TEST_SETUP_EXE", "CG_TEST_SETUP"],
  (setupExe, setup) =>
    withTemp((dir) => {
      const manifest = extractSetup(setup, dir);
      const setups = manifest.payloads.filter(
        (p) => p.container && p.filePath.split(/[\\/]/).at(-1).toLowerCase() === "cg-setup.exe",
      );
      assert.deepEqual(setups.map((p) => [p.id, p.filePath]).sort(), [
        ["Configure", "configure\\cg-setup.exe"],
        ["Preflight", "preflight\\cg-setup.exe"],
        ["Purge", "purge\\cg-setup.exe"],
      ]);
      const built = readFileSync(setupExe);
      for (const p of setups) {
        // Where check() reads it: its FilePath, or its SourcePath, under its container's folder.
        const file = [p.filePath, p.sourcePath]
          .map((name) => join(dir, "c", p.container, ...name.split(/[\\/]/)))
          .find((candidate) => existsSync(candidate));
        assert.ok(file, `${p.filePath} extracted`);
        assert.ok(readFileSync(file).equals(built), `${p.filePath} is the cg-setup.exe built`);
      }
    }),
);

test("check names its usage and exits 2 when an asset is not given", () => {
  const r = spawnSync(process.execPath, [SCRIPT, "check", "--version", "1.2.3"], { encoding: "utf8" });
  assert.equal(r.status, 2, r.stdout + r.stderr);
  assert.match(r.stderr, /usage/);
  // Every asset but the cg-setup asset given: still the usage, before any file is read.
  const all = ["--exe", "a.exe", "--msi", "a.msi", "--setup", "s.exe", "--setup-exe", "cg-setup.exe"];
  const noAsset = spawnSync(process.execPath, [SCRIPT, "check", "--version", "1.2.3", ...all, "--notices", "n.txt"], { encoding: "utf8" });
  assert.equal(noAsset.status, 2, noAsset.stdout + noAsset.stderr);
  assert.match(noAsset.stderr, /usage: .*--setup-asset <cg-setup-X\.Y\.Z-x86_64-pc-windows-msvc\.exe>/);
  // SPEC-029: every asset but the notices given.
  const noNotices = spawnSync(process.execPath, [SCRIPT, "check", "--version", "1.2.3", ...all, "--setup-asset", "cg-setup-1.2.3.exe"], { encoding: "utf8" });
  assert.equal(noNotices.status, 2, noNotices.stdout + noNotices.stderr);
  assert.match(noNotices.stderr, /usage: .*--notices <cyberguard-agent-X\.Y\.Z-x64-third-party-notices\.txt>/);
});

// --- The source archive ------------------------------------------------------------------

/** A tar.gz as git archive writes one: ustar headers, a pax header for a long path. */
function tarGz(entries) {
  const blocks = [];
  const pad = (b) => Buffer.concat([b, Buffer.alloc((512 - (b.length % 512)) % 512)]);
  const header = (name, size, type, mode, linkname = "") => {
    const h = Buffer.alloc(512);
    h.write(name, 0, 100, "utf8");
    h.write(`${mode.toString(8).padStart(7, "0")}\0`, 100, "latin1");
    h.write("0000000\0", 108, "latin1");
    h.write("0000000\0", 116, "latin1");
    h.write(`${size.toString(8).padStart(11, "0")}\0`, 124, "latin1");
    h.write("00000000000\0", 136, "latin1");
    h.write("        ", 148, "latin1");
    h.write(type, 156, "latin1");
    h.write(linkname, 157, 100, "utf8");
    h.write("ustar\0" + "00", 257, "latin1");
    let sum = 0;
    for (const b of h) sum += b;
    h.write(`${sum.toString(8).padStart(6, "0")}\0 `, 148, "latin1");
    return h;
  };
  const record = (key, value) => {
    const body = ` ${key}=${value}\n`;
    let length = Buffer.byteLength(body);
    length += String(length + String(length).length).length;
    return Buffer.from(`${length}${body}`, "utf8");
  };
  for (const e of entries) {
    let name = e.path;
    if (Buffer.byteLength(name) > 100) {
      const pax = record("path", e.path);
      blocks.push(header("pax_header", pax.length, "x", 0o644), pad(pax));
      name = e.path.slice(0, 100);
    }
    const bytes = e.bytes ?? Buffer.alloc(0);
    const type = e.type === "directory" ? "5" : e.type === "symlink" ? "2" : "0";
    blocks.push(header(name, type === "0" ? bytes.length : 0, type, e.mode ?? (type === "5" ? 0o775 : 0o664), e.linkname ?? ""));
    if (type === "0") blocks.push(pad(bytes));
  }
  blocks.push(Buffer.alloc(1024));
  return gzipSync(Buffer.concat(blocks));
}

const LICENCE = Buffer.from("Copyright (c) .NET Foundation and contributors.\n\nMicrosoft Reciprocal License (MS-RL)\n\nThis license governs use.\n");
const LONG = `src/test/data/${"deep/".repeat(20)}licence.txt`;
const WIX_FILES = [
  { path: "LICENSE.TXT", bytes: LICENCE },
  { path: "OSMFEULA.txt", bytes: Buffer.from("OSMF EULA\n") },
  { path: "src/a.txt", bytes: Buffer.from("a\nb\n") },
  { path: "build.sh", bytes: Buffer.from("#!/bin/sh\n"), mode: "100755" },
  { path: LONG, bytes: Buffer.from("a test's licence\n") },
];
const SETUP_FILES = [
  { path: "bundle/Bundle.wxs", bytes: Buffer.from("<Wix />\n") },
  { path: "bundle/theme/LICENSE.TXT", bytes: LICENCE },
];
// The release's commit's tree (SPEC-029 §Data contracts §2, item 5): a file with CRLF line endings,
// an executable, and the setup's sources among the rest.
const OWN_FILES = [
  { path: "README.md", bytes: Buffer.from("# CyberGuard\n") },
  { path: "docs/windows.txt", bytes: Buffer.from("a\r\nb\r\n") },
  { path: "deploy/windows/bundle/Bundle.wxs", bytes: Buffer.from("<Wix />\n") },
  { path: "deploy/docker/setup.sh", bytes: Buffer.from("#!/bin/sh\n"), mode: "100755" },
];
const toTree = (files) => files.map((f) => ({ mode: f.mode ?? "100644", type: "blob", id: blobId(f.bytes), path: f.path }));

function expected(files = WIX_FILES) {
  const tree = toTree(files);
  const own = toTree(OWN_FILES);
  return { release: "7.0.1", wixTree: treeId(tree), tree, setupFiles: SETUP_FILES, licence: LICENCE, version: "1.2.3", ownTree: treeId(own), own };
}

function crafted({ wix = WIX_FILES, setup = SETUP_FILES, own = OWN_FILES } = {}) {
  const entries = [{ path: "wix-7.0.1/", type: "directory" }];
  for (const f of wix) entries.push({ path: `wix-7.0.1/${f.path}`, bytes: f.bytes, mode: f.mode === "100755" ? 0o775 : 0o664 });
  for (const f of setup) entries.push({ path: `cyberguard-setup/deploy/windows/${f.path}`, bytes: f.bytes });
  for (const f of own) entries.push({ path: `cyberguard-1.2.3/${f.path}`, bytes: f.bytes, mode: f.mode === "100755" ? 0o775 : 0o664 });
  return tarGz(entries);
}

test("the archive's reader reads ustar and pax entries, and its verifier passes the archive made for it", () => {
  const entries = readTarGz(crafted());
  const files = entries.filter((e) => e.type === "file").map((e) => e.path);
  assert.ok(files.includes(`wix-7.0.1/${LONG}`), `the pax path was read: ${files}`);
  assert.equal(entries.find((e) => e.path === "wix-7.0.1/build.sh").mode & 0o111, 0o111 & 0o775);
  assert.deepEqual(verifyArchive(entries, expected()), []);
});

test("an archive whose LICENSE.TXT had its line endings converted is refused", () => {
  const crlf = Buffer.from(LICENCE.toString("latin1").replaceAll("\n", "\r\n"), "latin1");
  const wix = WIX_FILES.map((f) => (f.path === "LICENSE.TXT" ? { ...f, bytes: crlf } : f));
  const problems = verifyArchive(readTarGz(crafted({ wix })), expected());
  assert.ok(problems.some((p) => /wix-7\.0\.1\/LICENSE\.TXT is not the blob/.test(p)), JSON.stringify(problems));
  assert.ok(problems.some((p) => /LICENSE\.TXT is not byte-identical/.test(p)), JSON.stringify(problems));
  assert.ok(problems.some((p) => /recomputes to tree/.test(p)), JSON.stringify(problems));
});

test("an archive that lacks a file of the tree, or holds one more, or one changed byte, is refused", () => {
  const cases = [
    ["a file missing", { wix: WIX_FILES.filter((f) => f.path !== "OSMFEULA.txt") }, /lacks wix-7\.0\.1\/OSMFEULA\.txt/],
    ["a test data file missing", { wix: WIX_FILES.filter((f) => f.path !== LONG) }, /lacks wix-7\.0\.1\/src\/test\/data/],
    ["a file added", { wix: [...WIX_FILES, { path: "extra.txt", bytes: Buffer.from("x") }] }, /wix-7\.0\.1\/extra\.txt is not in the pinned tree/],
    [
      "a byte changed",
      { wix: WIX_FILES.map((f) => (f.path === "src/a.txt" ? { ...f, bytes: Buffer.from("a\nc\n") } : f)) },
      /wix-7\.0\.1\/src\/a\.txt is not the blob/,
    ],
    [
      "an executable bit lost",
      { wix: WIX_FILES.map((f) => (f.path === "build.sh" ? { ...f, mode: "100644" } : f)) },
      /wix-7\.0\.1\/build\.sh.*mode/,
    ],
    ["a setup file missing", { setup: SETUP_FILES.slice(1) }, /lacks cyberguard-setup\/deploy\/windows\/bundle\/Bundle\.wxs/],
    [
      "the theme's licence changed",
      { setup: [SETUP_FILES[0], { ...SETUP_FILES[1], bytes: Buffer.from("other") }] },
      /cyberguard-setup\/deploy\/windows\/bundle\/theme\/LICENSE\.TXT/,
    ],
  ];
  for (const [name, change, pattern] of cases) {
    const problems = verifyArchive(readTarGz(crafted(change)), expected());
    assert.ok(problems.some((p) => pattern.test(p)), `${name}: ${JSON.stringify(problems)}`);
  }
  const outside = tarGz([{ path: "elsewhere.txt", bytes: Buffer.from("x") }]);
  assert.ok(verifyArchive(readTarGz(outside), expected()).some((p) => /elsewhere\.txt is outside/.test(p)));
});

// SPEC-029 notices_ac_004: the release's commit's tree under cyberguard-X.Y.Z/, its tree ID
// recomputed; a file changed, missing or converted to CRLF is refused.
test("an archive whose cyberguard-X.Y.Z/ is not the commit's tree is refused", () => {
  const lf = OWN_FILES.map((f) => (f.path === "docs/windows.txt" ? { ...f, bytes: Buffer.from("a\nb\n") } : f));
  const cases = [
    ["a file converted from CRLF", { own: lf }, /^cyberguard-1\.2\.3\/docs\/windows\.txt is not the blob [0-9a-f]{40} the release's commit's tree holds$/],
    ["a file missing", { own: OWN_FILES.filter((f) => f.path !== "README.md") }, /^the archive lacks cyberguard-1\.2\.3\/README\.md$/],
    ["a file added", { own: [...OWN_FILES, { path: "extra.txt", bytes: Buffer.from("x") }] }, /^cyberguard-1\.2\.3\/extra\.txt is not in the release's commit's tree$/],
    [
      "a byte changed",
      { own: OWN_FILES.map((f) => (f.path === "README.md" ? { ...f, bytes: Buffer.from("# CyberGuarD\n") } : f)) },
      /^cyberguard-1\.2\.3\/README\.md is not the blob/,
    ],
    ["an executable bit lost", { own: OWN_FILES.map((f) => (f.path === "deploy/docker/setup.sh" ? { ...f, mode: "100644" } : f)) }, /setup\.sh has mode 100644, not the tree's 100755/],
  ];
  for (const [name, change, pattern] of cases) {
    const problems = verifyArchive(readTarGz(crafted(change)), expected());
    assert.ok(problems.some((p) => pattern.test(p)), `${name}: ${JSON.stringify(problems)}`);
    assert.ok(problems.some((p) => /^the archive's cyberguard-1\.2\.3\/ recomputes to tree [0-9a-f]{40}, not the release's commit's tree [0-9a-f]{40}$/.test(p)), `${name}: ${JSON.stringify(problems)}`);
  }
  // Without the directory at all.
  const none = verifyArchive(readTarGz(crafted({ own: [] })), expected());
  assert.ok(none.some((p) => /recomputes to tree \(nothing\)/.test(p)), JSON.stringify(none));
});

test("a damaged archive is refused by its reader", () => {
  const tar = gunzipSync(crafted());
  const damaged = Buffer.from(tar);
  damaged[600] ^= 1;
  assert.throws(() => readTarGz(gzipSync(damaged)), /checksum/);
  assert.throws(() => readTarGz(gzipSync(tar.subarray(0, 1024))), /truncated/);
});

// --- git: the tree ID, and the archive built from a local upstream -----------------------

const GIT_IDENTITY = ["-c", "user.name=cg-test", "-c", "user.email=cg-test@example.invalid", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"];

function git(gitDir, args, { input, env } = {}) {
  const r = spawnSync("git", [...GIT_IDENTITY, "--git-dir", gitDir, ...args], { input, env: { ...process.env, ...env }, maxBuffer: 64 * 1024 * 1024 });
  assert.equal(r.status, 0, `git ${args.join(" ")}: ${r.stderr}`);
  return r.stdout.toString("utf8").trim();
}

/** A bare repository's commit of `files`, made from objects alone, with no checkout. */
function commitFiles(gitDir, files, parent) {
  const index = join(dirname(gitDir), `index-${Math.random().toString(16).slice(2)}`);
  for (const f of files) {
    const id = git(gitDir, ["hash-object", "-w", "--no-filters", "--stdin"], { input: f.bytes });
    git(gitDir, ["update-index", "--add", "--cacheinfo", `${f.mode ?? "100644"},${id},${f.path}`], { env: { GIT_INDEX_FILE: index } });
  }
  const tree = git(gitDir, ["write-tree"], { env: { GIT_INDEX_FILE: index } });
  rmSync(index, { force: true });
  const commit = git(gitDir, ["commit-tree", tree, ...(parent ? ["-p", parent] : []), "-m", "fixture"]);
  return { tree, commit };
}

function bare(dir, name) {
  const path = join(dir, name);
  spawnSync("git", ["init", "--bare", "-q", path]);
  return path;
}

test("treeId recomputes the ID git writes for the same files", () =>
  withTemp((dir) => {
    const repo = bare(dir, "t.git");
    const files = [
      { path: "a.b", bytes: Buffer.from("1") },
      { path: "a/b", bytes: Buffer.from("2") },
      { path: "a-c", bytes: Buffer.from("3"), mode: "100755" },
      { path: "z/y/x.txt", bytes: Buffer.from("4\r\n") },
      { path: "link", bytes: Buffer.from("a/b"), mode: "120000" },
    ];
    const { tree } = commitFiles(repo, files);
    const entries = files.map((f) => ({ mode: f.mode ?? "100644", type: "blob", id: blobId(f.bytes), path: f.path }));
    assert.equal(treeId(entries), tree);
    assert.equal(blobId(Buffer.from("1")), git(repo, ["hash-object", "--stdin"], { input: Buffer.from("1") }));
  }));

/** A local upstream holding WiX-like files under an annotated tag v7.0.1, and a repository pinning it. */
function fixture(dir, { pinTree, tagOther = false, themeLicence = LICENCE } = {}) {
  mkdirSync(dir, { recursive: true });
  const upstream = bare(dir, "upstream.git");
  const files = [
    ...WIX_FILES,
    // git archive would convert, or leave out, these but for the attributes the archive overrides.
    { path: ".gitattributes", bytes: Buffer.from("* text eol=crlf\nsrc/ignored.txt export-ignore\nsrc/subst.txt export-subst\n") },
    { path: "src/ignored.txt", bytes: Buffer.from("left out by export-ignore\n") },
    { path: "src/subst.txt", bytes: Buffer.from("$Format:%H$\n") },
    { path: "src/crlf.txt", bytes: Buffer.from("a\r\nb\r\n") },
    { path: "src/link", bytes: Buffer.from("a.txt"), mode: "120000" },
  ];
  const pinned = commitFiles(upstream, files);
  const tagged = tagOther ? commitFiles(upstream, [...files, { path: "later.txt", bytes: Buffer.from("later") }], pinned.commit) : pinned;
  git(upstream, ["tag", "-a", "-m", "v7.0.1", "v7.0.1", tagged.commit]);
  git(upstream, ["update-ref", "refs/heads/main", tagged.commit]);

  const repo = bare(dir, "repo.git");
  const pins = { wixRelease: "7.0.1", wixInformationalVersion: `7.0.1+${pinned.commit.slice(0, 7)}`, wixCommit: pinned.commit, wixTree: pinTree ?? pinned.tree };
  const setup = [
    { path: "deploy/windows/pins/pins.json", bytes: Buffer.from(JSON.stringify(pins)) },
    { path: "deploy/windows/bundle/Bundle.wxs", bytes: Buffer.from("<Wix />\n") },
    { path: "deploy/windows/bundle/CyberGuardSetup.wixproj", bytes: Buffer.from("<Project />\n") },
    { path: "deploy/windows/bundle/packages.lock.json", bytes: Buffer.from("{}\n") },
    { path: "deploy/windows/Directory.Build.props", bytes: Buffer.from("<Project />\n") },
    { path: "deploy/windows/Directory.Build.targets", bytes: Buffer.from("<Project />\n") },
    { path: "deploy/windows/global.json", bytes: Buffer.from("{}\n") },
    { path: "deploy/windows/nuget.config", bytes: Buffer.from("<configuration />\n") },
    { path: "deploy/windows/bundle/theme/CyberGuardTheme.xml", bytes: Buffer.from("<Theme />\n") },
    { path: "deploy/windows/bundle/theme/CyberGuardTheme.wxl", bytes: Buffer.from("<WixLocalization />\n") },
    { path: "deploy/windows/msi/Package.wxs", bytes: Buffer.from("not the setup's\n") },
    ...(themeLicence ? [{ path: "deploy/windows/bundle/theme/LICENSE.TXT", bytes: themeLicence }] : []),
    // The rest of the commit's tree, which cyberguard-X.Y.Z/ holds as committed: git archive would
    // convert, leave out or substitute these but for the attributes the archive overrides.
    { path: ".gitattributes", bytes: Buffer.from("* text eol=crlf\nREADME.md export-ignore\ndocs/subst.txt export-subst\n") },
    { path: "README.md", bytes: Buffer.from("# CyberGuard\n") },
    { path: "docs/subst.txt", bytes: Buffer.from("$Format:%H$\n") },
    { path: "docs/crlf.txt", bytes: Buffer.from("a\r\nb\r\n") },
    { path: "deploy/docker/setup.sh", bytes: Buffer.from("#!/bin/sh\n"), mode: "100755" },
    { path: LONG, bytes: Buffer.from("a long path\n") },
  ];
  const own = commitFiles(repo, setup);
  return { repo, ref: own.commit, remote: pathToFileURL(upstream).href, pinned, version: "1.2.3", own: { tree: own.tree, files: setup.length } };
}

test("the archive holds the pinned tree's files as committed and the setup's sources, and is verified", () =>
  withTemp((dir) => {
    const { repo, ref, remote, pinned, version } = fixture(dir);
    const out = join(dir, "out");
    const result = buildArchive({ repo, ref, out, remote, version });
    assert.equal(result.archive, join(out, "wix-7.0.1-source.tar.gz"));
    const entries = readTarGz(readFileSync(result.archive));
    const file = (p) => entries.find((e) => e.path === p && e.type !== "directory");
    assert.deepEqual(file("wix-7.0.1/src/crlf.txt").bytes, Buffer.from("a\r\nb\r\n"));
    assert.deepEqual(file("wix-7.0.1/src/a.txt").bytes, Buffer.from("a\nb\n"));
    assert.deepEqual(file("wix-7.0.1/src/subst.txt").bytes, Buffer.from("$Format:%H$\n"));
    assert.ok(file("wix-7.0.1/src/ignored.txt"), "an export-ignore file is archived");
    assert.equal(file("wix-7.0.1/src/link").type, "symlink");
    assert.ok(file(`wix-7.0.1/${LONG}`));
    assert.deepEqual(file("cyberguard-setup/deploy/windows/bundle/theme/LICENSE.TXT").bytes, LICENCE);
    assert.ok(file("cyberguard-setup/deploy/windows/nuget.config"));
    assert.equal(file("cyberguard-setup/deploy/windows/msi/Package.wxs"), undefined);
    assert.equal(file("cyberguard-setup/deploy/windows/pins/pins.json"), undefined);
    assert.equal(result.wixFiles, WIX_FILES.length + 5);
    assert.equal(result.tree, pinned.tree);
  }));

// SPEC-029 §Data contracts §2, item 5, and notices_ac_004: the tree of the release's commit under
// cyberguard-X.Y.Z/, every path of it, each blob as committed, no attribute applied.
test("the archive holds the release's commit's tree under cyberguard-X.Y.Z/, as committed, and is verified", () =>
  withTemp((dir) => {
    const { repo, ref, remote, version, own } = fixture(dir);
    const result = buildArchive({ repo, ref, out: join(dir, "out"), remote, version });
    const entries = readTarGz(readFileSync(result.archive));
    const file = (p) => entries.find((e) => e.path === p && e.type !== "directory");
    const ownPaths = entries.filter((e) => e.type !== "directory" && e.path.startsWith("cyberguard-1.2.3/"));
    assert.equal(ownPaths.length, own.files);
    assert.deepEqual(file("cyberguard-1.2.3/docs/crlf.txt").bytes, Buffer.from("a\r\nb\r\n"));
    assert.deepEqual(file("cyberguard-1.2.3/docs/subst.txt").bytes, Buffer.from("$Format:%H$\n"));
    assert.ok(file("cyberguard-1.2.3/README.md"), "an export-ignore file is archived");
    assert.ok(file("cyberguard-1.2.3/deploy/windows/msi/Package.wxs"), "every path of the tree, not the setup's sources alone");
    assert.ok(file("cyberguard-1.2.3/deploy/windows/pins/pins.json"));
    assert.equal(file("cyberguard-1.2.3/deploy/docker/setup.sh").mode & 0o111, 0o111 & 0o775);
    assert.ok(file(`cyberguard-1.2.3/${LONG}`), "a long path, through a pax header");
    assert.equal(result.ownTree, own.tree);
    assert.equal(result.ownFiles, own.files);
    // The setup's sources stay under cyberguard-setup/.
    assert.ok(file("cyberguard-setup/deploy/windows/bundle/Bundle.wxs"));
  }));

test("no archive is built without a release version of the form X.Y.Z", () =>
  withTemp((dir) => {
    const upstream = fixture(join(dir, "f"));
    const out = join(dir, "out");
    for (const version of [undefined, "1.2", "v1.2.3"]) {
      assert.throws(() => buildArchive({ ...upstream, out, version }), /release version .* is not X\.Y\.Z/, String(version));
    }
    assert.ok(!existsSync(join(out, "wix-7.0.1-source.tar.gz")));
  }));

test("no archive is built for a pinned tree the commit does not have, or a tag naming another commit", () =>
  withTemp((dir) => {
    const wrongTree = fixture(join(dir, "tree"), { pinTree: "0123456789abcdef0123456789abcdef01234567" });
    const out = join(dir, "out");
    // The commit's own tree check, before any archive is made: not the archive's recomputed tree.
    assert.throws(() => buildArchive({ ...wrongTree, out }), /^Error: the commit [0-9a-f]{40}'s tree is [0-9a-f]{40}, not the pinned 0123456789abcdef0123456789abcdef01234567$/);
    assert.ok(!existsSync(join(out, "wix-7.0.1-source.tar.gz")));
    const otherTag = fixture(join(dir, "tag"), { tagOther: true });
    assert.throws(() => buildArchive({ ...otherTag, out }), /tag v7\.0\.1 .*names [0-9a-f]{40}, not the pinned/);
    assert.ok(!existsSync(join(out, "wix-7.0.1-source.tar.gz")));
  }));

test("no archive is left when the theme's LICENSE.TXT is not WiX's, or is absent", () =>
  withTemp((dir) => {
    const out = join(dir, "out");
    const changed = fixture(join(dir, "changed"), { themeLicence: Buffer.from(LICENCE.toString().replaceAll("\n", "\r\n")) });
    assert.throws(() => buildArchive({ ...changed, out }), /LICENSE\.TXT is not byte-identical/);
    assert.ok(!existsSync(join(out, "wix-7.0.1-source.tar.gz")));
    const absent = fixture(join(dir, "absent"), { themeLicence: null });
    assert.throws(() => buildArchive({ ...absent, out }), /bundle\/theme\/LICENSE\.TXT/);
    assert.ok(!existsSync(join(out, "wix-7.0.1-source.tar.gz")));
  }));

test("git runs with no inherited GIT_* variable and no system or global configuration", () => {
  const parent = {
    PATH: "p",
    GIT_CONFIG_PARAMETERS: "'url.https://example.invalid/.insteadof'='https://github.com/'",
    GIT_CONFIG_COUNT: "1",
    GIT_CONFIG_KEY_0: "transfer.fsckObjects",
    GIT_CONFIG_VALUE_0: "false",
    GIT_ALTERNATE_OBJECT_DIRECTORIES: "/elsewhere/objects",
    GIT_OBJECT_DIRECTORY: "/elsewhere/objects",
    Git_Dir: "/other.git",
    GIT_INDEX_FILE: "/inherited/index",
    GIT_CONFIG_GLOBAL: "/home/.gitconfig",
    GIT_CONFIG_NOSYSTEM: "0",
  };
  const quiet = { PATH: "p", GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null" };
  assert.deepEqual(gitEnvironment(parent), quiet);
  const own = { GIT_INDEX_FILE: "/scratch/index", GIT_WORK_TREE: "/scratch/empty" };
  assert.deepEqual(gitEnvironment(parent, own), { ...quiet, ...own });
  assert.throws(() => gitEnvironment(parent, { GIT_DIR: "/x" }), /GIT_DIR/);
});

test("the archive is built as pinned with a GIT_CONFIG_PARAMETERS, an alternate object directory and a global configuration in the environment", () =>
  withTemp((dir) => {
    const upstream = fixture(join(dir, "f"));
    const global = join(dir, "global.gitconfig");
    // Each one, if it reached git, would end it: a malformed parameter, a malformed file.
    writeFileSync(global, "[core\nnot a configuration line\n");
    const set = { GIT_CONFIG_PARAMETERS: "not a parameter", GIT_ALTERNATE_OBJECT_DIRECTORIES: join(dir, "missing", "objects"), GIT_CONFIG_GLOBAL: global };
    const saved = Object.fromEntries(Object.keys(set).map((k) => [k, process.env[k]]));
    Object.assign(process.env, set);
    try {
      const result = buildArchive({ ...upstream, out: join(dir, "out") });
      assert.equal(result.tree, upstream.pinned.tree);
      assert.ok(existsSync(result.archive));
    } finally {
      for (const [k, v] of Object.entries(saved)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
    }
  }));

test("archive names its usage and exits 2 without --out or --version", () => {
  const r = spawnSync(process.execPath, [SCRIPT, "archive"], { encoding: "utf8" });
  assert.equal(r.status, 2, r.stdout + r.stderr);
  assert.match(r.stderr, /usage/);
  withTemp((dir) => {
    // A ref that does not exist: the usage comes before anything is read or fetched.
    const noVersion = spawnSync(process.execPath, [SCRIPT, "archive", "--out", dir, "--ref", "refs/cg-test/none"], { encoding: "utf8" });
    assert.equal(noVersion.status, 2, noVersion.stdout + noVersion.stderr);
    assert.match(noVersion.stderr, /usage: release-windows\.mjs archive --out <dir> --version X\.Y\.Z/);
  });
});

test("the setup's sources the archive takes are point 3's list, and the fetch checks its objects", () => {
  assert.deepEqual([...SETUP_SOURCES], ["bundle/Bundle.wxs", "bundle/CyberGuardSetup.wixproj", "bundle/packages.lock.json", "Directory.Build.props", "Directory.Build.targets", "global.json", "nuget.config", "bundle/theme/"]);
  assert.equal(WIX_REMOTE, "https://github.com/wixtoolset/wix");
  assert.deepEqual([...FETCH_CHECKS], ["-c", "transfer.fsckObjects=true", "-c", "fetch.fsckObjects=true"]);
  assert.equal(WIX_COPYRIGHT_LINE, "Copyright (c) .NET Foundation and contributors. All rights reserved.");
});
