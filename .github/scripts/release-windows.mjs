#!/usr/bin/env node
// SPEC-024 Amendment 2026-11-14, points 2, 3 and 6, the Amendment 2026-11-19, point 11 (the
// cg-setup asset), and the Amendment 2026-12-05 (third) (the checks beyond point 2): the release's
// Windows assets. release.yml's
// agent job runs this on the assets it builds from the tag, before it attests them, and
// package-ci's dry run runs it on the assets it builds at a fixture version (points 1 and 6).
//
//   node .github/scripts/release-windows.mjs check --version X.Y.Z --exe <cg-agent.exe> \
//     --msi <msi> --setup <setup.exe> --setup-exe <cg-setup.exe> \
//     --setup-asset <cg-setup-X.Y.Z-x86_64-pc-windows-msvc.exe> \
//     --notices <cyberguard-agent-X.Y.Z-x64-third-party-notices.txt> [--packages <dir>]
//
// runs every check of point 2, of point 11 and of the Amendment 2026-12-05 (third) and prints one
// `PASS <check>` or `FAIL <check>: <reason>` line for each, going on past a failure, and exits 1 if
// any failed. It installs nothing and runs neither
// the MSI nor the setup: it reads the executables' PE images, opens the MSI's database read-only
// through msi.dll, and extracts the setup's and the MSI's payloads with the pinned `wix` tool. The
// setup's engine and its bootstrapper application are compared with the pinned packages, read
// from the user's default nuget global packages folder (NUGET_PACKAGES is not read), or from
// --packages, which a run of the check alone names (the Amendment 2026-12-05 (third), point 6).
//
//   node .github/scripts/release-windows.mjs archive --out <dir> --version X.Y.Z [--ref <ref>]
//
// builds point 3's wix-<release>-source.tar.gz in <dir>: the pinned WiX commit's whole tree,
// fetched by its ID from WiX's repository with git's object checks on, the setup's own sources
// from this repository at <ref> (HEAD by default), and, under cyberguard-X.Y.Z/, <ref>'s whole
// tree as git's objects hold it (SPEC-029 §Data contracts §2, item 5). It reads the archive back
// and refuses it, removed and with the reason named, unless its wix-<release>/ is exactly the
// pinned tree, its cyberguard-X.Y.Z/ exactly <ref>'s tree, and its LICENSE.TXT the theme's copy.
//
//   node .github/scripts/release-windows.mjs build --version X.Y.Z --out <dir> --work <dir> [--report <licences.md>]
//
// is point 1 for release.yml's agent job and package-ci's dry run alike: the pins checked, then
// the six assets (SPEC-029's notices the sixth) built from this checkout into <dir>, which must be empty, the intermediate files
// in <work>, which must be empty too, then `check` and `archive` on them; with --report, the licence
// report must carry the archive's LICENSE.TXT. Relative paths are taken from the current directory.
// It refuses a checkout with a change or an untracked file where the build reads it, and runs each
// build step without the variables that would change what it builds (SCRUBBED_VARIABLES). Any
// failure ends it with exit 1 and leaves no attestable set.
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { crc32, gunzipSync, inflateRawSync } from "node:zlib";

const REPO = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const WINDOWS = join(REPO, "deploy", "windows");

/**
 * The checks of point 2, with the Amendment 2026-11-19, point 11's on the cg-setup asset (its
 * imports, and its bytes those of the cg-setup.exe built), and the Amendment 2026-12-05 (third)'s
 * (one string table per version resource, no embedded UI or chainer, the setup's container, its
 * UX and its engine), in the order `check` prints them.
 */
export const CHECKS = [
  "agent --version",
  "agent version resource",
  "agent string tables",
  "agent imports",
  "agent message table",
  "cg-setup.exe version resource",
  "cg-setup.exe string tables",
  "cg-setup.exe imports",
  "cg-setup.exe asset",
  "msi product version",
  "msi file table",
  "msi custom actions",
  "msi embedded ui and chainer",
  "setup version resource",
  "setup string tables",
  "setup copyright",
  "setup registered version",
  "setup container",
  "setup msi payload",
  "setup cg-setup.exe payloads",
  "setup ux",
  "setup engine",
  "msi agent payload",
  "msi notices payload",
  "notices file",
];

/**
 * The DLLs the agent may import, each one part of every supported Windows (SPEC-001 NFR-004).
 * Beyond these, an API set other than the C runtime's is the system's too. This mirrors
 * SYSTEM_DLLS in agent/cg-agent/tests/package_executable.rs, which a test holds it to.
 */
export const SYSTEM_DLLS = Object.freeze([
  "advapi32.dll",
  "bcrypt.dll",
  "bcryptprimitives.dll",
  "combase.dll",
  "crypt32.dll",
  "fwpuclnt.dll",
  "iphlpapi.dll",
  "kernel32.dll",
  "ntdll.dll",
  "ole32.dll",
  "oleaut32.dll",
  "powrprof.dll",
  "shell32.dll",
  "tdh.dll",
  "user32.dll",
  "wevtapi.dll",
  "ws2_32.dll",
]);

/**
 * The DLLs cg-setup.exe may import (the Amendment 2026-11-19, point 11): the agent's list, whose
 * user32.dll its dialog imports too, with version.dll, which its reading of the installed agent's
 * version imports, and without powrprof.dll, which the agent alone needs (SPEC-036 Amendment
 * 2026-12-25), each one part of every supported Windows.
 */
export const SETUP_SYSTEM_DLLS = Object.freeze(
  [...SYSTEM_DLLS.filter((dll) => dll !== "powrprof.dll"), "version.dll"].sort(),
);

/** The agent's message table entries (the Amendment 2026-11-09, item 4). */
export const MESSAGE_IDS = Object.freeze([1000, 1001, 1002, 1003]);

/** VS_FF_PRERELEASE, the pre-release flag of a version resource's file flags (point 8). */
export const VS_FF_PRERELEASE = 0x2;

/** WiX's copyright line, as burn.exe states it, which the setup's version resource holds (points 2 and 10). */
export const WIX_COPYRIGHT_LINE = "Copyright (c) .NET Foundation and contributors. All rights reserved.";

/** Git's object checks on the fetch, both settings, so that no configuration turns them off (point 3). */
export const FETCH_CHECKS = Object.freeze(["-c", "transfer.fsckObjects=true", "-c", "fetch.fsckObjects=true"]);

/** WiX's upstream repository, from which point 3 fetches the pinned commit. */
export const WIX_REMOTE = "https://github.com/wixtoolset/wix";

/** The setup's own sources under deploy/windows/ that the archive holds (point 3); a path ending in / is a directory. */
export const SETUP_SOURCES = Object.freeze([
  "bundle/Bundle.wxs",
  "bundle/CyberGuardSetup.wixproj",
  "bundle/packages.lock.json",
  "Directory.Build.props",
  "Directory.Build.targets",
  "global.json",
  "nuget.config",
  "bundle/theme/",
]);

/** The theme's copy of WiX's LICENSE.TXT, which the licence report reads (point 4). */
const THEME_LICENCE = "bundle/theme/LICENSE.TXT";

/**
 * The Amendment 2026-12-05 (third), point 4: the setup's UX, closed to its six payloads by their
 * FilePath, wixstdba.exe the primary one. A seventh, a DLL for one, would sit beside wixstdba.exe
 * when it runs, where it could be loaded.
 */
export const UX_PAYLOADS = Object.freeze(["wixstdba.exe", "thm.xml", "thm.wxl", "logo.png", "BootstrapperApplicationData.xml", "BootstrapperExtensionData.xml"]);

/** What each UX payload the check compares is compared with (point 4); the two data files are the binder's output. */
const UX_SOURCES = Object.freeze({
  "wixstdba.exe": "the pinned extension's x64 wixstdba.exe",
  "logo.png": "the pinned extension's logo.png",
  "thm.xml": "the repository's CyberGuardTheme.xml",
  "thm.wxl": "the repository's CyberGuardTheme.wxl",
});

/** The repository's theme files the setup's build reads (bundle/Bundle.wxs), which its UX carries as thm.xml and thm.wxl. */
const THEME_FILES = Object.freeze({ "thm.xml": "bundle/theme/CyberGuardTheme.xml", "thm.wxl": "bundle/theme/CyberGuardTheme.wxl" });

/** The pinned packages the checks read (point 6): the wix tool's, which holds the engine, and the extension's. */
const WIX_PACKAGE = "wix";
const EXTENSION_PACKAGE = "WixToolset.BootstrapperApplications.wixext";

/** Point 5: the engine, the pinned wix package's x64 burn.exe (the same file as WixToolset.Sdk's x64 ones). */
export const BURN_ENTRY = "tools/net8.0/any/x64/burn.exe";

/** Point 4: the pinned extension's DLL, whose embedded library holds the bootstrapper application and logo.png. */
export const EXTENSION_ENTRY = "wixext7/WixToolset.BootstrapperApplications.wixext.dll";

/** Point 5: the engine's sections the setup holds its own of, its bundle's data and its resources. */
const OWN_SECTIONS = Object.freeze([".wixburn", ".rsrc"]);

const IMAGE_FILE_MACHINE_AMD64 = 0x8664;
const RT_MESSAGETABLE = 11;
const RT_VERSION = 16;

// --- PE images --------------------------------------------------------------------------

function u16(buf, at) {
  if (at < 0 || at + 2 > buf.length) throw new Error(`the file ends before offset ${at}`);
  return buf.readUInt16LE(at);
}

function u32(buf, at) {
  if (at < 0 || at + 4 > buf.length) throw new Error(`the file ends before offset ${at}`);
  return buf.readUInt32LE(at);
}

/**
 * A PE image's headers: its machine, entry point, section table and data directories, and the file
 * offset of a relative virtual address.
 */
function peImage(buf) {
  if (buf.length < 0x40 || buf.toString("latin1", 0, 2) !== "MZ") throw new Error("not an MZ image");
  const pe = u32(buf, 0x3c);
  if (buf.toString("latin1", pe, pe + 4) !== "PE\0\0") throw new Error("no PE signature");
  const machine = u16(buf, pe + 4);
  const count = u16(buf, pe + 6);
  const optional = pe + 24;
  const magic = u16(buf, optional);
  if (magic !== 0x10b && magic !== 0x20b) throw new Error(`optional header magic ${magic.toString(16)} is neither PE32 nor PE32+`);
  const plus = magic === 0x20b;
  const entryPoint = u32(buf, optional + 16);
  const imageBase = plus ? Number(buf.readBigUInt64LE(optional + 24)) : u32(buf, optional + 28);
  const directories = u32(buf, optional + (plus ? 108 : 92));
  const sectionTable = optional + u16(buf, pe + 20);
  const sections = [];
  for (let i = 0; i < count; i += 1) {
    const s = sectionTable + i * 40;
    const virtualSize = u32(buf, s + 8);
    const rawSize = u32(buf, s + 16);
    sections.push({
      name: buf.toString("latin1", s, s + 8).replace(/\0+$/, ""),
      va: u32(buf, s + 12),
      virtualSize,
      raw: u32(buf, s + 20),
      rawSize,
      characteristics: u32(buf, s + 36),
      size: Math.max(virtualSize, rawSize),
    });
  }
  return {
    imageBase,
    machine,
    entryPoint,
    sections,
    directory(index) {
      if (index >= directories) return { rva: 0, size: 0 };
      const at = optional + (plus ? 112 : 96) + index * 8;
      return { rva: u32(buf, at), size: u32(buf, at + 4) };
    },
    offset(rva) {
      const s = sections.find((x) => rva >= x.va && rva < x.va + x.size);
      if (!s) throw new Error(`RVA 0x${rva.toString(16)} is in no section`);
      return rva - s.va + s.raw;
    },
  };
}

function cString(buf, at) {
  const end = buf.indexOf(0, at);
  if (end === -1) throw new Error(`no NUL after offset ${at}`);
  return buf.toString("latin1", at, end);
}

/**
 * The DLL names of the import and delay-import tables, each with its file offset, read as
 * package_executable.rs reads them.
 */
export function readImportEntries(buf) {
  const image = peImage(buf);
  const out = [];
  // [directory index, descriptor size, offset of its Name field]
  for (const [index, size, nameField] of [
    [1, 20, 12],
    [13, 32, 4],
  ]) {
    const { rva } = image.directory(index);
    if (rva === 0) continue;
    for (let at = image.offset(rva); ; at += size) {
      if (at + size > buf.length) throw new Error("an import table runs past the image");
      if (buf.subarray(at, at + size).every((b) => b === 0)) break;
      let name = u32(buf, at + nameField);
      // A delay-load descriptor whose attributes lack bit 0 holds virtual addresses, not RVAs.
      if (index === 13 && (u32(buf, at) & 1) === 0) name -= image.imageBase;
      const offset = image.offset(name);
      out.push({ name: cString(buf, offset), offset });
    }
  }
  return out;
}

/** The DLL names the image imports, delay-loaded ones included. */
export function readImports(buf) {
  return readImportEntries(buf).map((e) => e.name);
}

/** The resources of a PE image: type, name and language (an ID, or a string), and the file offset and size of each one's data. */
export function readResources(buf) {
  const image = peImage(buf);
  const { rva } = image.directory(2);
  if (rva === 0) return [];
  const base = image.offset(rva);
  const out = [];
  const seen = new Set();
  const walk = (at, path) => {
    if (seen.has(at)) throw new Error("the resource directory loops");
    seen.add(at);
    const entries = u16(buf, at + 12) + u16(buf, at + 14);
    for (let i = 0; i < entries; i += 1) {
      const entry = at + 16 + i * 8;
      const nameField = u32(buf, entry);
      const dataField = u32(buf, entry + 4);
      let id = nameField & 0xffff;
      if (nameField & 0x80000000) {
        const s = base + (nameField & 0x7fffffff);
        id = buf.toString("utf16le", s + 2, s + 2 + u16(buf, s) * 2);
      }
      const subdirectory = (dataField & 0x80000000) !== 0;
      if (subdirectory !== path.length < 2) throw new Error("the resource directory is not type, name and language");
      if (subdirectory) {
        walk(base + (dataField & 0x7fffffff), [...path, id]);
      } else {
        const leaf = base + dataField;
        const size = u32(buf, leaf + 4);
        const offset = image.offset(u32(buf, leaf));
        if (offset + size > buf.length) throw new Error("a resource runs past the image");
        out.push({ type: path[0], name: path[1], language: id, offset, size });
      }
    }
  };
  walk(base, []);
  return out;
}

/** One block of a version resource: its key, its value's place, and its children. */
function versionBlock(buf, at, base) {
  const align = (p) => p + ((4 - ((p - base) % 4)) % 4);
  const length = u16(buf, at);
  const valueLength = u16(buf, at + 2);
  const type = u16(buf, at + 4);
  if (length < 6) throw new Error("a version block is shorter than its header");
  const end = at + length;
  let p = at + 6;
  let key = "";
  for (; p + 2 <= end && u16(buf, p) !== 0; p += 2) key += String.fromCharCode(u16(buf, p));
  p = align(p + 2);
  const valueAt = p;
  // wType 1 counts a text value in characters, wType 0 a binary one in bytes; WiX's binder writes
  // a string's value as wType 0. Its text is read up to its NUL, within the value and the block.
  p = Math.min(end, valueAt + (type === 1 ? valueLength * 2 : valueLength));
  let q = valueAt;
  while (q + 2 <= p && u16(buf, q) !== 0) q += 2;
  const text = buf.toString("utf16le", valueAt, q);
  const children = [];
  for (p = align(p); p + 6 <= end; ) {
    const child = versionBlock(buf, p, base);
    if (child.length === 0) break;
    children.push(child);
    p = align(p + child.length);
  }
  return { key, length, valueAt, valueLength, text, children };
}

/**
 * The version resource: the numeric file and product versions as [a, b, c, d], the file flags and
 * their mask, the file offset of VS_FIXEDFILEINFO, and the strings of its first string table (each
 * table's under stringTables, by language and code page, the first of a key kept), and the keys of
 * every string table of every StringFileInfo, in order, under tables (the Amendment 2026-12-05
 * (third), point 1).
 */
export function readVersionInfo(buf) {
  const found = readResources(buf).filter((r) => r.type === RT_VERSION);
  if (found.length !== 1) throw new Error(`the image holds ${found.length} version resources, not one`);
  const { offset } = found[0];
  const root = versionBlock(buf, offset, offset);
  if (root.key !== "VS_VERSION_INFO") throw new Error(`the version resource's key is ${JSON.stringify(root.key)}`);
  const fixed = root.valueAt;
  if (root.valueLength < 52 || u32(buf, fixed) !== 0xfeef04bd) throw new Error("the version resource has no VS_FIXEDFILEINFO");
  const version = (ms, ls) => [u32(buf, ms) >>> 16, u32(buf, ms) & 0xffff, u32(buf, ls) >>> 16, u32(buf, ls) & 0xffff];
  const stringTables = {};
  const tables = [];
  for (const info of root.children.filter((c) => c.key === "StringFileInfo")) {
    for (const table of info.children) {
      tables.push(table.key);
      stringTables[table.key] ??= Object.fromEntries(table.children.map((s) => [s.key, s.text ?? ""]));
    }
  }
  return {
    fileVersion: version(fixed + 8, fixed + 12),
    productVersion: version(fixed + 16, fixed + 20),
    fileFlagsMask: u32(buf, fixed + 24),
    fileFlags: u32(buf, fixed + 28),
    fixedOffset: fixed,
    strings: Object.values(stringTables)[0] ?? {},
    stringTables,
    tables,
  };
}

/** The IDs of the entries of the image's message tables, in every language, sorted. */
export function readMessageIds(buf) {
  const ids = new Set();
  for (const r of readResources(buf).filter((x) => x.type === RT_MESSAGETABLE)) {
    const blocks = u32(buf, r.offset);
    if (4 + blocks * 12 > r.size) throw new Error("a message table's blocks run past it");
    for (let i = 0; i < blocks; i += 1) {
      const low = u32(buf, r.offset + 4 + i * 12);
      const high = u32(buf, r.offset + 8 + i * 12);
      if (high < low || high - low > 0xffff) throw new Error(`a message block runs from ${low} to ${high}`);
      for (let id = low; id <= high; id += 1) ids.add(id);
    }
  }
  return [...ids].sort((a, b) => a - b);
}

/**
 * A PE image's layout as the Amendment 2026-12-05 (third), point 5 compares it: its machine, its
 * entry point, its section table ({ name, va, virtualSize, raw, rawSize, characteristics }) and its
 * sixteen data directories ({ rva, size }, those the image does not have read as empty).
 */
export function readPeLayout(buf) {
  const image = peImage(buf);
  return {
    machine: image.machine,
    entryPoint: image.entryPoint,
    sections: image.sections.map(({ name, va, virtualSize, raw, rawSize, characteristics }) => ({ name, va, virtualSize, raw, rawSize, characteristics })),
    directories: Array.from({ length: 16 }, (_, i) => image.directory(i)),
  };
}

const hex = (n) => `0x${n.toString(16)}`;

/** A section's raw bytes; a section that runs past the file is refused. */
function sectionBytes(buf, section) {
  if (section.raw + section.rawSize > buf.length) throw new Error(`${section.name} runs past the end of the file`);
  return buf.subarray(section.raw, section.raw + section.rawSize);
}

/**
 * The Amendment 2026-12-05 (third), point 5: the setup's engine is the pinned burn.exe. The
 * setup's section table names burn.exe's sections, in its order; each section but .wixburn and
 * .rsrc has burn.exe's raw size and bytes, virtual size and characteristics; each section before
 * .rsrc is at burn.exe's virtual address; the entry point is burn.exe's; and every data directory
 * that points before .rsrc, in either image, is burn.exe's. Setup resources that outgrow
 * burn.exe's .rsrc move .reloc, its directory and the image's size, which this allows.
 */
export function engineProblems(setup, burn) {
  const s = readPeLayout(setup);
  const b = readPeLayout(burn);
  const names = (layout) => layout.sections.map((x) => x.name).join(", ");
  if (names(s) !== names(b)) return [`the setup's sections are ${names(s)}, not burn.exe's ${names(b)}`];
  const rsrc = b.sections.findIndex((x) => x.name === ".rsrc");
  if (rsrc === -1) return ["burn.exe has no .rsrc section"];
  const out = [];
  if (s.entryPoint !== b.entryPoint) out.push(`the entry point is ${hex(s.entryPoint)}, not burn.exe's ${hex(b.entryPoint)}`);
  b.sections.forEach((theirs, i) => {
    const ours = s.sections[i];
    if (i < rsrc && ours.va !== theirs.va) out.push(`${theirs.name} is at ${hex(ours.va)}, not burn.exe's ${hex(theirs.va)}`);
    if (OWN_SECTIONS.includes(theirs.name)) return;
    if (ours.rawSize !== theirs.rawSize) out.push(`${theirs.name} has ${ours.rawSize} raw bytes, not burn.exe's ${theirs.rawSize}`);
    else if (!sectionBytes(setup, ours).equals(sectionBytes(burn, theirs))) out.push(`${theirs.name} is not byte-identical to burn.exe's`);
    if (ours.virtualSize !== theirs.virtualSize) out.push(`${theirs.name}'s virtual size is ${hex(ours.virtualSize)}, not burn.exe's ${hex(theirs.virtualSize)}`);
    if (ours.characteristics !== theirs.characteristics) {
      out.push(`${theirs.name}'s characteristics are ${hex(ours.characteristics)}, not burn.exe's ${hex(theirs.characteristics)}`);
    }
  });
  const [ourLimit, theirLimit] = [s.sections[rsrc].va, b.sections[rsrc].va];
  b.directories.forEach((theirs, i) => {
    const ours = s.directories[i];
    if (ours.rva === theirs.rva && ours.size === theirs.size) return;
    if (ours.rva >= ourLimit && theirs.rva >= theirLimit) return;
    out.push(`data directory ${i} is ${hex(ours.rva)}/${ours.size}, not burn.exe's ${hex(theirs.rva)}/${theirs.size}`);
  });
  return out;
}

// --- Zip archives: the pinned packages and the library the extension embeds ---------------

/**
 * A zip archive that is the whole of `buf`, read with Node's zlib (the Amendment 2026-12-05
 * (third), point 4): one disk, no ZIP64, no encryption, each entry stored or deflated and named
 * once, the central directory ending where the end record starts and the end record ending the
 * file. `read(name)` returns an entry's bytes, its size and CRC-32 checked.
 */
export function readZip(buf) {
  let end = -1;
  for (let at = buf.length - 22; at >= 0 && at >= buf.length - 22 - 0xffff; at -= 1) {
    if (buf.readUInt32LE(at) === 0x06054b50 && at + 22 + buf.readUInt16LE(at + 20) === buf.length) {
      end = at;
      break;
    }
  }
  if (end === -1) throw new Error("not a zip archive: no end of central directory record ends it");
  const total = u16(buf, end + 10);
  const size = u32(buf, end + 12);
  const start = u32(buf, end + 16);
  if (total === 0xffff || size === 0xffffffff || start === 0xffffffff) throw new Error("a ZIP64 archive, which this reader does not read");
  if (u16(buf, end + 4) !== 0 || u16(buf, end + 6) !== 0 || u16(buf, end + 8) !== total) throw new Error("an archive of several disks");
  if (start + size !== end) throw new Error("the central directory does not end where its end record starts");
  const entries = new Map();
  let at = start;
  for (let i = 0; i < total; i += 1) {
    if (at + 46 > end || u32(buf, at) !== 0x02014b50) throw new Error(`no central directory entry at offset ${at}`);
    const flags = u16(buf, at + 8);
    const method = u16(buf, at + 10);
    const nameLength = u16(buf, at + 28);
    const next = at + 46 + nameLength + u16(buf, at + 30) + u16(buf, at + 32);
    if (next > end) throw new Error(`the central directory entry at offset ${at} runs past it`);
    const encoding = flags & 0x800 ? "utf8" : "latin1";
    const name = buf.toString(encoding, at + 46, at + 46 + nameLength);
    const entry = { encoding, method, crc: u32(buf, at + 16), compressedSize: u32(buf, at + 20), size: u32(buf, at + 24), local: u32(buf, at + 42) };
    if (flags & 0x1) throw new Error(`${name} is encrypted`);
    if (method !== 0 && method !== 8) throw new Error(`${name} uses compression method ${method}, neither stored nor deflated`);
    if ([entry.compressedSize, entry.size, entry.local].includes(0xffffffff)) throw new Error(`${name} has ZIP64 sizes, which this reader does not read`);
    if (entries.has(name)) throw new Error(`${name} is in the archive twice`);
    entries.set(name, entry);
    at = next;
  }
  if (at !== end) throw new Error("the central directory holds more than its entries");
  return {
    names: [...entries.keys()],
    read(name) {
      const e = entries.get(name);
      if (!e) throw new Error(`the archive has no ${name}`);
      if (u32(buf, e.local) !== 0x04034b50) throw new Error(`${name} has no local header`);
      const nameLength = u16(buf, e.local + 26);
      if (buf.toString(e.encoding, e.local + 30, e.local + 30 + nameLength) !== name) throw new Error(`${name}'s local header names another file`);
      const data = e.local + 30 + nameLength + u16(buf, e.local + 28);
      if (data + e.compressedSize > start) throw new Error(`${name} runs into the central directory`);
      const raw = buf.subarray(data, data + e.compressedSize);
      let bytes;
      if (e.method === 0) {
        bytes = Buffer.from(raw);
      } else {
        try {
          bytes = inflateRawSync(raw, { maxOutputLength: Math.max(1, e.size) });
        } catch (error) {
          throw new Error(`${name} does not inflate to its ${e.size} bytes: ${error instanceof Error ? error.message : String(error)}`);
        }
      }
      if (bytes.length !== e.size) throw new Error(`${name} is ${bytes.length} bytes, not its ${e.size}`);
      if (crc32(bytes) !== e.crc) throw new Error(`${name} fails its CRC-32`);
      return bytes;
    },
  };
}

/**
 * The manifest resources a .NET assembly embeds, each one's bytes, in the order its CLI header's
 * resources directory holds them: each one prefixed by its length, on an 8-byte boundary.
 */
export function readManagedResources(buf) {
  const image = peImage(buf);
  const cli = image.directory(14);
  if (cli.rva === 0) throw new Error("the image has no CLI header");
  const header = image.offset(cli.rva);
  const rva = u32(buf, header + 24);
  const size = u32(buf, header + 28);
  if (rva === 0 || size === 0) return [];
  const base = image.offset(rva);
  if (base + size > buf.length) throw new Error("the managed resources run past the image");
  const out = [];
  for (let at = 0; at < size; at = Math.ceil(at / 8) * 8) {
    if (at + 4 > size) throw new Error("a managed resource's length runs past the resources");
    const length = buf.readUInt32LE(base + at);
    if (at + 4 + length > size) throw new Error("a managed resource runs past the resources");
    out.push(buf.subarray(base + at + 4, base + at + 4 + length));
    at += 4 + length;
  }
  return out;
}

/**
 * The library the pinned WixToolset.BootstrapperApplications.wixext embeds in its DLL (point 4): the
 * one zip archive among its manifest resources.
 */
export function readBootstrapperLibrary(dll) {
  const zips = readManagedResources(dll).filter((r) => r.length >= 4 && r.readUInt32LE(0) === 0x04034b50);
  if (zips.length !== 1) throw new Error(`the extension's DLL holds ${zips.length} zip archives, not one`);
  return readZip(zips[0]);
}

/** The library's x64 wixstdba.exe (point 4): among its entries wix-ir/wixstdba.exe and wix-ir/wixstdba.exe-<n>, the one PE image for x64. */
export function x64Wixstdba(library) {
  const named = library.names.filter((n) => /^wix-ir\/wixstdba\.exe(-\d+)?$/.test(n));
  const x64 = [];
  for (const name of named) {
    const bytes = library.read(name);
    let machine;
    try {
      machine = peImage(bytes).machine;
    } catch {
      machine = undefined;
    }
    if (machine === IMAGE_FILE_MACHINE_AMD64) x64.push(bytes);
  }
  if (x64.length !== 1) throw new Error(`the library holds ${x64.length} x64 wixstdba.exe, not one, among ${named.join(", ") || "no wixstdba.exe"}`);
  return x64[0];
}

/**
 * The folder the pinned packages are read from (the Amendment 2026-12-05 (third), point 6): the
 * user's default nuget global packages folder, where the build's restores write once it has
 * removed NUGET_PACKAGES from their environment (SCRUBBED_VARIABLES). NUGET_PACKAGES is not read.
 */
export function defaultPackagesFolder() {
  return join(homedir(), ".nuget", "packages");
}

/**
 * A pinned package's .nupkg in `folder`, as nuget lays it out (<id>/<version>/<id>.<version>.nupkg,
 * in lower case), read as a zip archive once its SHA-512 is the one pins.json records, the bytes
 * verify-pins.mjs checks. A package not found there is refused.
 */
export function readPinnedPackage(id, folder, pinned = pins()) {
  const p = pinned.packages.find((x) => x.id === id);
  if (!p) throw new Error(`pins.json does not pin ${id}`);
  const lower = id.toLowerCase();
  const file = join(folder, lower, p.version, `${lower}.${p.version}.nupkg`);
  if (!existsSync(file)) throw new Error(`${id} ${p.version} is not found at ${file}`);
  const bytes = readFileSync(file);
  const digest = createHash("sha512").update(bytes).digest("base64");
  if (digest !== p.sha512) throw new Error(`${id} ${p.version} at ${file} is not the pinned package: its SHA-512 is ${digest}, not ${p.sha512}`);
  return readZip(bytes);
}

// --- Point 2's checks, on what the readers read -----------------------------------------

const quoted = (v) => (v === undefined ? "(none)" : JSON.stringify(v));

/** The imports outside `allowed` (the agent's SYSTEM_DLLS by default) and the API sets other than the C runtime's. */
export function foreignImports(names, allowed = SYSTEM_DLLS) {
  return names.filter((name) => {
    const n = name.toLowerCase();
    const apiSet = n.startsWith("api-ms-win-") && !n.startsWith("api-ms-win-crt-");
    return !apiSet && !allowed.includes(n);
  });
}

/** An executable's imports, `file` named in the problem; the agent's by default. */
export function importProblems(names, { allowed = SYSTEM_DLLS, file = "cg-agent.exe" } = {}) {
  if (names.length === 0) return ["no import was read"];
  const foreign = foreignImports(names, allowed);
  return foreign.length === 0 ? [] : [`${file} needs a DLL the endpoint may not have: ${foreign.join(", ")}`];
}

/** The cg-setup asset is byte-identical to the cg-setup.exe built, which the setup carries (the Amendment 2026-11-19, point 11). */
export function setupAssetProblems(asset, built) {
  const [a, b] = [sha256(asset), sha256(built)];
  return a === b ? [] : [`the cg-setup.exe asset is not byte-identical to the cg-setup.exe built: sha256 ${a}, not ${b}`];
}

export function versionOutputProblems(output, version) {
  const printed = output.replace(/(\r?\n)+$/, "");
  return printed === `cg-agent ${version}` ? [] : [`--version printed ${quoted(printed)}, not "cg-agent ${version}"`];
}

function prereleaseProblems(info) {
  return info.fileFlags & VS_FF_PRERELEASE ? [`the pre-release flag (VS_FF_PRERELEASE) is set in its file flags 0x${info.fileFlags.toString(16)}`] : [];
}

function stringProblems(info, keys, version) {
  return keys.filter((k) => info.strings[k] !== version).map((k) => `${k} ${quoted(info.strings[k])}, not "${version}"`);
}

/** The agent's version resource: X.Y.Z.0 in numbers, X.Y.Z in strings, and no pre-release flag. */
export function agentVersionProblems(info, version) {
  const numeric = `${version}.0`;
  const out = [];
  for (const [what, v] of [
    ["file", info.fileVersion],
    ["product", info.productVersion],
  ]) {
    if (v.join(".") !== numeric) out.push(`numeric ${what} version ${v.join(".")}, not ${numeric}`);
  }
  return [...out, ...stringProblems(info, ["FileVersion", "ProductVersion"], version), ...prereleaseProblems(info)];
}

/** cg-setup.exe's ProductVersion string, and no pre-release flag. */
export function setupExeVersionProblems(info, version) {
  return [...stringProblems(info, ["ProductVersion"], version), ...prereleaseProblems(info)];
}

/**
 * The Amendment 2026-12-05 (third), point 1: the version resource holds exactly one string table,
 * the one point 2's strings are read from.
 */
export function stringTableProblems(info) {
  const n = info.tables.length;
  return n === 1 ? [] : [`the version resource holds ${n} string tables${n > 0 ? ` (${info.tables.join(", ")})` : ""}, not one`];
}

/** The setup's ProductVersion string. */
export function setupVersionProblems(info, version) {
  return stringProblems(info, ["ProductVersion"], version);
}

/** The setup's LegalCopyright holds WiX's line (point 10). */
export function setupCopyrightProblems(info) {
  const c = info.strings.LegalCopyright;
  return c?.includes(WIX_COPYRIGHT_LINE) ? [] : [`LegalCopyright ${quoted(c)} lacks WiX's line ${quoted(WIX_COPYRIGHT_LINE)}`];
}

/** The message table holds entries 1000 to 1003, and neither 999 nor 1004 (point 2). */
export function messageIdProblems(ids) {
  const out = MESSAGE_IDS.filter((id) => !ids.includes(id)).map((id) => `entry ${id} is missing`);
  for (const id of [999, 1004].filter((x) => ids.includes(x))) out.push(`entry ${id} is in the table, beside 1000 to 1003`);
  return out;
}

// --- The MSI, through msi.dll -------------------------------------------------------------

// Its database opened read-only (msiOpenDatabaseModeReadOnly, 0); one tab-separated line a row.
const MSI_SCRIPT = `
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
function Call($o, $m, $a) { $o.GetType().InvokeMember($m, 'InvokeMethod', $null, $o, $a) }
$installer = New-Object -ComObject WindowsInstaller.Installer
$db = Call $installer 'OpenDatabase' @($env:CG_MSI, 0)
function Rows($tag, $sql) {
  $view = Call $db 'OpenView' @($sql)
  [void](Call $view 'Execute' $null)
  while ($null -ne ($r = Call $view 'Fetch' $null)) {
    $n = [int]$r.GetType().InvokeMember('FieldCount', 'GetProperty', $null, $r, $null)
    $fields = @($tag)
    for ($k = 1; $k -le $n; $k++) { $fields += [string]$r.GetType().InvokeMember('StringData', 'GetProperty', $null, $r, [object[]]@([int]$k)) }
    [Console]::Out.WriteLine(($fields -join "\`t"))
  }
  [void](Call $view 'Close' $null)
}
Rows 'table' 'SELECT \`Name\` FROM \`_Tables\`'
Rows 'version' 'SELECT \`Value\` FROM \`Property\` WHERE \`Property\` = ''ProductVersion'''
Rows 'file' 'SELECT \`File\`, \`FileName\` FROM \`File\`'
$tables = @()
$view = Call $db 'OpenView' @('SELECT \`Name\` FROM \`_Tables\`')
[void](Call $view 'Execute' $null)
while ($null -ne ($r = Call $view 'Fetch' $null)) { $tables += [string]$r.GetType().InvokeMember('StringData', 'GetProperty', $null, $r, [object[]]@([int]1)) }
[void](Call $view 'Close' $null)
if ($tables -contains 'CustomAction') { Rows 'action' 'SELECT \`Action\` FROM \`CustomAction\`' }
if ($tables -contains 'Binary') { Rows 'binary' 'SELECT \`Name\` FROM \`Binary\`' }
function Keys($tag, $table) {
  $view = Call $db 'OpenView' @('SELECT * FROM \`' + $table + '\`')
  [void](Call $view 'Execute' $null)
  while ($null -ne ($r = Call $view 'Fetch' $null)) {
    $key = '(a key that is not text)'
    try { $key = [string]$r.GetType().InvokeMember('StringData', 'GetProperty', $null, $r, [object[]]@([int]1)) } catch { }
    [Console]::Out.WriteLine($tag + "\`t" + $key)
  }
  [void](Call $view 'Close' $null)
}
if ($tables -contains 'MsiEmbeddedUI') { Keys 'embeddedui' 'MsiEmbeddedUI' }
if ($tables -contains 'MsiEmbeddedChainer') { Keys 'chainer' 'MsiEmbeddedChainer' }
[Console]::Out.WriteLine('end')
`;

/**
 * PowerShell 7 where it is installed: Windows PowerShell 5.1 fails as the runner's Administrator
 * (CLAUDE.md, *Windows CI job*), so on a GitHub runner its absence is a failure, not a fallback.
 */
function powershell() {
  if (spawnSync("pwsh", ["-NoProfile", "-NonInteractive", "-Command", "exit 0"]).status === 0) return "pwsh";
  if (process.env.GITHUB_ACTIONS === "true") throw new Error("pwsh is not on this runner: the MSI is read through PowerShell 7 alone");
  return "powershell";
}

/**
 * The MSI's tables, ProductVersion, File rows, custom actions, Binary rows, and the first field of
 * each MsiEmbeddedUI and MsiEmbeddedChainer row, read through msi.dll.
 */
export function readMsi(path) {
  const r = spawnSync(powershell(), ["-NoProfile", "-NonInteractive", "-Command", MSI_SCRIPT], {
    encoding: "utf8",
    env: { ...process.env, CG_MSI: resolve(path) },
  });
  const lines = (r.stdout ?? "").split(/\r?\n/).filter((l) => l !== "");
  if (r.status !== 0 || lines.at(-1) !== "end") {
    throw new Error(`msi.dll did not read ${path}: exit ${r.status}: ${(r.stderr ?? "").trim().split(/\r?\n/)[0] ?? ""}`);
  }
  const facts = { tables: [], productVersion: [], files: [], customActions: [], binaries: [], embeddedUi: [], embeddedChainers: [] };
  for (const line of lines.slice(0, -1)) {
    const [tag, ...fields] = line.split("\t");
    if (tag === "table") facts.tables.push(fields[0]);
    else if (tag === "version") facts.productVersion.push(fields[0]);
    else if (tag === "file") facts.files.push({ key: fields[0], name: fields[1] });
    else if (tag === "action") facts.customActions.push(fields[0]);
    else if (tag === "binary") facts.binaries.push(fields[0]);
    else if (tag === "embeddedui") facts.embeddedUi.push(fields[0]);
    else if (tag === "chainer") facts.embeddedChainers.push(fields[0]);
  }
  return facts;
}

export function msiVersionProblems(facts, version) {
  if (facts.productVersion.length !== 1) return [`the Property table holds ${facts.productVersion.length} ProductVersion rows, not one`];
  return facts.productVersion[0] === version ? [] : [`ProductVersion ${facts.productVersion[0]}, not ${version}`];
}

/** The files the MSI installs, by their long names: the agent's executable and, beside it, SPEC-029's notices. */
export const MSI_FILES = Object.freeze(["cg-agent.exe", "THIRD-PARTY-NOTICES.txt"]);

/** A File row's long name: a FileName is short|long, or one name. */
const longName = (f) => f.name.split("|").at(-1);

/**
 * The File table holds two files, the agent's executable and THIRD-PARTY-NOTICES.txt (SPEC-029
 * notices_ac_002, in place of point 2's one file).
 */
export function msiFileProblems(facts) {
  if (facts.files.length !== MSI_FILES.length) {
    return [`the File table holds ${facts.files.length} files, not two: ${facts.files.map((f) => `${f.key} (${f.name})`).join(", ")}`];
  }
  const names = facts.files.map(longName);
  return MSI_FILES.every((n) => names.includes(n)) ? [] : [`the File table's files are ${names.join(" and ")}, not ${MSI_FILES.join(" and ")}`];
}

/** The size the notices file stays under (SPEC-029 §Operational §3 and its Risks: its size is a check line of the build). */
export const NOTICES_LIMIT = 1024 * 1024;

/**
 * SPEC-029 §Data contracts §1: the notices asset is the file of the release's version, UTF-8 with
 * LF line endings, under 1 MiB.
 */
export function noticesFileProblems(bytes, version) {
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return ["the notices are not valid UTF-8"];
  }
  const out = [];
  const header = `CyberGuard ${version}: third-party notices for the Windows binaries`;
  if (!text.startsWith(`${header}\n`)) out.push(`the notices do not start with ${JSON.stringify(header)}`);
  if (text.includes("\r")) out.push("the notices have CR line endings");
  if (bytes.length >= NOTICES_LIMIT) out.push(`the notices are ${bytes.length} bytes, past 1 MiB`);
  return out;
}

/** No Binary table, and the CustomAction table absent or empty (#158). */
export function msiCustomActionProblems(facts) {
  const out = [];
  if (facts.tables.includes("Binary")) out.push(`the database has a Binary table${facts.binaries.length > 0 ? ` (${facts.binaries.join(", ")})` : ""}`);
  if (facts.customActions.length > 0) out.push(`the CustomAction table holds ${facts.customActions.join(", ")}`);
  return out;
}

/**
 * The Amendment 2026-12-05 (third), point 2: no MsiEmbeddedUI and no MsiEmbeddedChainer row, two
 * other ways Windows Installer runs code of the package; either table may be there, empty.
 */
export function msiEmbeddedProblems(facts) {
  return [
    ...(facts.embeddedUi.length > 0 ? [`the MsiEmbeddedUI table holds ${facts.embeddedUi.join(", ")}`] : []),
    ...(facts.embeddedChainers.length > 0 ? [`the MsiEmbeddedChainer table holds ${facts.embeddedChainers.join(", ")}`] : []),
  ];
}

// --- The setup's manifest and payloads -------------------------------------------------------

const XML_ENTITIES = Object.freeze({ quot: '"', amp: "&", lt: "<", gt: ">", apos: "'" });

/** An attribute value's text: XML's five entities and its numeric character references read, any other refused. */
function xmlText(raw) {
  return raw.replace(/&([^;&]*);|&/g, (_, ref) => {
    if (ref === undefined) throw new Error(`the manifest has a bare & in ${JSON.stringify(raw)}`);
    if (Object.hasOwn(XML_ENTITIES, ref)) return XML_ENTITIES[ref];
    const number = /^#(?:x([0-9a-fA-F]+)|([0-9]+))$/.exec(ref);
    if (!number) throw new Error(`the manifest has the entity &${ref}; which XML does not define`);
    return String.fromCodePoint(Number.parseInt(number[1] ?? number[2], number[1] ? 16 : 10));
  });
}

const XML_NAME = /[A-Za-z_][\w.:-]*/y;
const XML_ATTRIBUTE = /([A-Za-z_][\w.:-]*)\s*=\s*(?:"([^"<]*)"|'([^'<]*)')/y;
const XML_SKIPPED = Object.freeze([
  ["<!--", "-->"],
  ["<![CDATA[", "]]>"],
  ["<?", "?>"],
  ["<!", ">"],
]);

/**
 * The elements of an XML document in document order, each { name, attributes, parents }: comments,
 * CDATA sections, processing instructions and the declaration skipped, as an XML reader skips them.
 * A tag it cannot read, an element left open or closed out of order, a name with a namespace
 * prefix, an attribute given twice or an entity XML does not define is refused: what Burn would read
 * there is not guessed.
 */
function xmlElements(xml) {
  const out = [];
  const open = [];
  for (let at = xml.indexOf("<"); at !== -1; at = xml.indexOf("<", at)) {
    const skipped = XML_SKIPPED.find(([start]) => xml.startsWith(start, at));
    if (skipped) {
      const end = xml.indexOf(skipped[1], at + skipped[0].length);
      if (end === -1) throw new Error(`the manifest's ${skipped[0]} at offset ${at} is not closed`);
      at = end + skipped[1].length;
      continue;
    }
    const closing = xml[at + 1] === "/";
    XML_NAME.lastIndex = at + (closing ? 2 : 1);
    const name = XML_NAME.exec(xml)?.[0];
    if (!name) throw new Error(`the manifest has a tag this reader cannot read at offset ${at}`);
    if (name.includes(":")) throw new Error(`the manifest's element ${name} has a namespace prefix, which this reader does not read`);
    let p = XML_NAME.lastIndex;
    let selfClosing = false;
    const attributes = {};
    for (;;) {
      while (p < xml.length && /\s/.test(xml[p])) p += 1;
      if (xml[p] === ">") {
        p += 1;
        break;
      }
      if (!closing && xml.startsWith("/>", p)) {
        p += 2;
        selfClosing = true;
        break;
      }
      if (closing) throw new Error(`the manifest's end tag ${name} at offset ${at} is malformed`);
      XML_ATTRIBUTE.lastIndex = p;
      const a = XML_ATTRIBUTE.exec(xml);
      if (!a) throw new Error(`the manifest's element ${name} at offset ${at} has an attribute this reader cannot read`);
      if (Object.hasOwn(attributes, a[1])) throw new Error(`the manifest's element ${name} has the attribute ${a[1]} twice`);
      attributes[a[1]] = xmlText(a[2] ?? a[3]);
      p = XML_ATTRIBUTE.lastIndex;
      if (p < xml.length && !/[\s/>]/.test(xml[p])) throw new Error(`the manifest's element ${name} at offset ${at} has attributes this reader cannot separate`);
    }
    if (closing) {
      if (open.at(-1) !== name) throw new Error(`the manifest's end tag ${name} does not close ${open.at(-1) ?? "an element"}`);
      open.pop();
    } else {
      out.push({ name, attributes, parents: [...open] });
      if (!selfClosing) open.push(name);
    }
    at = p;
  }
  if (open.length > 0) throw new Error(`the manifest's element ${open.at(-1)} is not closed`);
  return out;
}

/**
 * Burn's manifest.xml: the versions its Registration elements register, its containers, its UX
 * elements and its payloads, each payload marked with whether it is inside the UX (the Amendment
 * 2026-12-05 (third), points 3 and 4).
 */
export function parseManifest(xml) {
  const elements = xmlElements(xml);
  const named = (name) => elements.filter((e) => e.name === name);
  return {
    registrations: named("Registration").map((e) => ({ version: e.attributes.Version })),
    containers: named("Container").map(({ attributes: a }) => ({ id: a.Id, attached: a.Attached, filePath: a.FilePath, downloadUrl: a.DownloadUrl })),
    ux: named("UX").map((e) => ({ primaryPayloadId: e.attributes.PrimaryPayloadId })),
    payloads: named("Payload").map(({ attributes: a, parents }) => ({
      id: a.Id,
      filePath: a.FilePath,
      sourcePath: a.SourcePath,
      container: a.Container,
      packaging: a.Packaging,
      downloadUrl: a.DownloadUrl,
      ux: parents.includes("UX"),
    })),
  };
}

/** A payload's file name, the last part of its FilePath, in lower case. */
const payloadName = (p) => String(p.filePath ?? "").split(/[\\/]/).at(-1).toLowerCase();

export function registeredVersionProblems(manifest, version) {
  if (manifest.registrations.length !== 1) return [`the manifest has ${manifest.registrations.length} Registration elements, not one`];
  const registered = manifest.registrations[0].version;
  return registered === version ? [] : [`the manifest registers ${registered}, not ${version}`];
}

/**
 * The payloads the setup carries, by their bytes: its one MSI is the MSI asset, and each
 * cg-setup.exe is the one built. Every payload is read, not only those in a container (the
 * Amendment 2026-12-05 (third), point 3). `digestOf(payload)` is the SHA-256 of the extracted file,
 * or undefined when it was not extracted.
 */
export function payloadProblems(manifest, digestOf, { msi, setupExe }) {
  const compare = (payloads, digest, what) =>
    payloads.flatMap((p) => {
      const actual = digestOf(p);
      if (actual === undefined) return [`the payload ${p.filePath} was not extracted`];
      return actual === digest ? [] : [`the payload ${p.filePath} is not ${what}`];
    });
  const msis = manifest.payloads.filter((p) => payloadName(p).endsWith(".msi"));
  const setups = manifest.payloads.filter((p) => payloadName(p) === "cg-setup.exe");
  return {
    msi: msis.length !== 1 ? [`the setup carries ${msis.length} MSI payloads, not one`] : compare(msis, msi, "the MSI asset"),
    setupExe: setups.length === 0 ? ["the setup carries no cg-setup.exe"] : compare(setups, setupExe, "cg-setup.exe"),
  };
}

/**
 * The Amendment 2026-12-05 (third), point 3: the manifest has one container, attached; each payload
 * outside the UX is embedded in it and is the MSI or a cg-setup.exe, which payloadProblems compares
 * by their bytes; and no container and no payload has a DownloadUrl.
 */
export function containerProblems(manifest) {
  const { containers, payloads } = manifest;
  const out = [];
  if (containers.length !== 1) out.push(`the manifest has ${containers.length} containers, not one`);
  for (const c of containers.filter((x) => x.attached !== "yes")) out.push(`the container ${c.id} is not attached`);
  const attached = containers.length === 1 && containers[0].attached === "yes" ? containers[0] : undefined;
  for (const p of payloads.filter((x) => !x.ux)) {
    if (!attached || p.packaging !== "embedded" || p.container !== attached.id) out.push(`the payload ${p.filePath} is not embedded in the attached container`);
    const name = payloadName(p);
    if (!name.endsWith(".msi") && name !== "cg-setup.exe") out.push(`the payload ${p.filePath} is neither the MSI nor a cg-setup.exe`);
  }
  for (const c of containers.filter((x) => x.downloadUrl !== undefined)) out.push(`the container ${c.id} has a DownloadUrl`);
  for (const p of payloads.filter((x) => x.downloadUrl !== undefined)) out.push(`the payload ${p.filePath} has a DownloadUrl`);
  return out;
}

/**
 * The Amendment 2026-12-05 (third), point 4: the manifest's one UX carries exactly its six payloads,
 * wixstdba.exe its primary one, and its wixstdba.exe, logo.png, thm.xml and thm.wxl are
 * byte-identical to `expected`'s (UX_SOURCES says whose). `read(payload)` is an extracted UX
 * payload's bytes, or undefined when it was not extracted. Its two data files, the binder's output
 * from Bundle.wxs, are compared with nothing.
 */
export function uxProblems(manifest, read, expected) {
  if (manifest.ux.length !== 1) return [`the manifest has ${manifest.ux.length} UX elements, not one`];
  const ux = manifest.payloads.filter((p) => p.ux);
  const names = ux.map((p) => p.filePath);
  const out = [];
  const extra = names.filter((n) => !UX_PAYLOADS.includes(n));
  if (extra.length > 0) out.push(`the UX carries ${extra.join(", ")} beside its six payloads`);
  for (const name of UX_PAYLOADS) {
    const count = names.filter((n) => n === name).length;
    if (count === 0) out.push(`the UX lacks ${name}`);
    else if (count > 1) out.push(`the UX carries ${name} ${count === 2 ? "twice" : `${count} times`}`);
  }
  const primary = ux.find((p) => p.id === manifest.ux[0].primaryPayloadId);
  if (primary?.filePath !== "wixstdba.exe") out.push(`the UX's primary payload is ${primary?.filePath ?? "(none)"}, not wixstdba.exe`);
  for (const [name, what] of Object.entries(UX_SOURCES)) {
    for (const p of ux.filter((x) => x.filePath === name)) {
      const bytes = read(p);
      if (bytes === undefined) out.push(`the UX payload ${name} was not extracted`);
      else if (!bytes.equals(expected[name])) out.push(`the UX payload ${name} is not ${what}`);
    }
  }
  return out;
}

// --- The check -------------------------------------------------------------------------------

const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

function pins() {
  return JSON.parse(readFileSync(join(WINDOWS, "pins", "pins.json"), "utf8"));
}

/** The pinned `wix` tool, from deploy/windows/, under the EULA Manuel accepted. */
function wix(args) {
  const r = spawnSync("dotnet", ["tool", "run", "wix", "--", ...args, "-acceptEula", pins().eulaId], {
    cwd: WINDOWS,
    encoding: "utf8",
    env: { ...process.env, DOTNET_CLI_TELEMETRY_OPTOUT: "1", DOTNET_NOLOGO: "1" },
  });
  if (r.status !== 0) {
    const said = `${r.stdout ?? ""}${r.stderr ?? ""}`.trim().split(/\r?\n/).filter((l) => /error/i.test(l)).join(" | ");
    throw new Error(`wix ${args.slice(0, 2).join(" ")} exited ${r.status}${said ? `: ${said}` : ""}`);
  }
}

/** The setup's payloads extracted into `dir`, which exists, with the pinned `wix`: its manifest. */
export function extractSetup(setup, dir) {
  wix(["burn", "extract", resolve(setup), "-o", join(dir, "c"), "-oba", join(dir, "ba")]);
  return parseManifest(readFileSync(join(dir, "ba", "manifest.xml"), "utf8"));
}

/**
 * Every check of point 2, of the Amendment 2026-11-19, point 11, and of the Amendment 2026-12-05
 * (third), on the assets, each one's problems listed; none stops the others. `setupExe` is the
 * cg-setup.exe built, which the setup carries, and `setupAsset` the release's cg-setup asset, whose
 * version resource and imports are read. `packages` is the nuget folder the pinned packages are
 * read from, the default one unless a run of the check alone names another (point 6).
 */
export function check({ version, exe, msi, setup, setupExe, setupAsset, notices, packages = defaultPackagesFolder() }) {
  const results = [];
  const run = (name, fn) => {
    let problems;
    try {
      problems = fn();
    } catch (e) {
      problems = [e instanceof Error ? e.message : String(e)];
    }
    results.push({ check: name, problems });
  };
  const once = (fn) => {
    let value;
    let error;
    let done = false;
    return () => {
      if (!done) {
        done = true;
        try {
          value = fn();
        } catch (e) {
          error = e;
        }
      }
      if (error) throw error;
      return value;
    };
  };

  const agent = once(() => readFileSync(exe));
  const agentInfo = once(() => readVersionInfo(agent()));
  run("agent --version", () => {
    const r = spawnSync(exe, ["--version"], { encoding: "utf8", timeout: 60_000 });
    if (r.error) throw r.error;
    return [...(r.status === 0 ? [] : [`--version exited ${r.status}`]), ...versionOutputProblems(r.stdout ?? "", version)];
  });
  run("agent version resource", () => agentVersionProblems(agentInfo(), version));
  run("agent string tables", () => stringTableProblems(agentInfo()));
  run("agent imports", () => importProblems(readImports(agent())));
  run("agent message table", () => messageIdProblems(readMessageIds(agent())));
  const asset = once(() => readFileSync(setupAsset));
  const assetInfo = once(() => readVersionInfo(asset()));
  run("cg-setup.exe version resource", () => setupExeVersionProblems(assetInfo(), version));
  run("cg-setup.exe string tables", () => stringTableProblems(assetInfo()));
  run("cg-setup.exe imports", () => importProblems(readImports(asset()), { allowed: SETUP_SYSTEM_DLLS, file: "cg-setup.exe" }));
  run("cg-setup.exe asset", () => setupAssetProblems(asset(), readFileSync(setupExe)));

  const facts = once(() => readMsi(msi));
  run("msi product version", () => msiVersionProblems(facts(), version));
  run("msi file table", () => msiFileProblems(facts()));
  run("msi custom actions", () => msiCustomActionProblems(facts()));
  run("msi embedded ui and chainer", () => msiEmbeddedProblems(facts()));

  const setupBytes = once(() => readFileSync(setup));
  const setupInfo = once(() => readVersionInfo(setupBytes()));
  run("setup version resource", () => setupVersionProblems(setupInfo(), version));
  run("setup string tables", () => stringTableProblems(setupInfo()));
  run("setup copyright", () => setupCopyrightProblems(setupInfo()));

  // The pinned packages, from `packages`, by their pinned bytes (the Amendment 2026-12-05 (third), point 6).
  const library = once(() => readBootstrapperLibrary(readPinnedPackage(EXTENSION_PACKAGE, packages).read(EXTENSION_ENTRY)));
  const burn = once(() => readPinnedPackage(WIX_PACKAGE, packages).read(BURN_ENTRY));

  const scratch = mkdtempSync(join(tmpdir(), "cg-release-check-"));
  try {
    const extracted = once(() => extractSetup(setup, scratch));
    // Where wix extracts a payload: a UX payload under ba/ by its FilePath, a container's under
    // the container's folder by its FilePath or its SourcePath; a path that would leave the
    // scratch directory is not read.
    const fileOf = (p) => {
      const places = p.ux ? [["ba", p.filePath]] : p.container ? [["c", p.container, p.filePath], ["c", p.container, p.sourcePath]] : [];
      for (const [root, ...names] of places) {
        const parts = names.flatMap((n) => String(n ?? "").split(/[\\/]/));
        if (parts.some((s) => s === "" || s === "." || s === ".." || s.includes(":"))) continue;
        const file = join(scratch, root, ...parts);
        if (existsSync(file)) return file;
      }
      return undefined;
    };
    const digestOf = (p) => {
      const file = fileOf(p);
      return file === undefined ? undefined : sha256(readFileSync(file));
    };
    const payloads = once(() => payloadProblems(extracted(), digestOf, { msi: sha256(readFileSync(msi)), setupExe: sha256(readFileSync(setupExe)) }));
    run("setup registered version", () => registeredVersionProblems(extracted(), version));
    run("setup container", () => containerProblems(extracted()));
    run("setup msi payload", () => payloads().msi);
    run("setup cg-setup.exe payloads", () => payloads().setupExe);
    run("setup ux", () => {
      const manifest = extracted();
      const theme = (name) => readFileSync(join(WINDOWS, ...THEME_FILES[name].split("/")));
      const expected = { "wixstdba.exe": x64Wixstdba(library()), "logo.png": library().read("wix-ir/logo.png"), "thm.xml": theme("thm.xml"), "thm.wxl": theme("thm.wxl") };
      return uxProblems(manifest, (p) => {
        const file = fileOf(p);
        return file === undefined ? undefined : readFileSync(file);
      }, expected);
    });
    run("setup engine", () => engineProblems(setupBytes(), burn()));

    // The MSI's files, extracted once by the pinned wix, each by its File row's key.
    const decompiled = once(() => wix(["msi", "decompile", resolve(msi), "-x", join(scratch, "m"), "-o", join(scratch, "m.wxs")]));
    const msiFile = (name, what) => {
      const rows = facts().files.filter((f) => longName(f) === name);
      if (rows.length !== 1) return { problems: [`the File table holds ${rows.length} files named ${name}, so ${what} is not known`] };
      decompiled();
      const file = join(scratch, "m", "File", rows[0].key);
      if (!existsSync(file)) return { problems: [`the MSI's file ${rows[0].key} was not extracted`] };
      return { key: rows[0].key, bytes: readFileSync(file), problems: [] };
    };
    run("msi agent payload", () => {
      const f = msiFile("cg-agent.exe", "the agent's");
      if (f.problems.length > 0) return f.problems;
      return sha256(f.bytes) === sha256(agent()) ? [] : [`the MSI's ${f.key} is not the raw executable`];
    });
    // SPEC-029 notices_ac_002: the MSI's THIRD-PARTY-NOTICES.txt is the notices asset.
    run("msi notices payload", () => {
      const f = msiFile("THIRD-PARTY-NOTICES.txt", "the notices'");
      if (f.problems.length > 0) return f.problems;
      return sha256(f.bytes) === sha256(readFileSync(notices)) ? [] : [`the MSI's ${f.key} is not the notices asset`];
    });
    run("notices file", () => noticesFileProblems(readFileSync(notices), version));
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
  return results;
}

// --- The source archive (point 3) ------------------------------------------------------------

/** A git blob's ID: the SHA-1 of "blob <length>\0" and the bytes. */
export function blobId(bytes) {
  return createHash("sha1").update(`blob ${bytes.length}\0`).update(bytes).digest("hex");
}

/** The ID of the git tree that holds `entries` ({ mode, id, path }), its subtrees written as git writes them. */
export function treeId(entries) {
  const root = new Map();
  for (const e of entries) {
    const parts = e.path.split("/");
    let dir = root;
    for (const part of parts.slice(0, -1)) {
      if (!dir.has(part)) dir.set(part, new Map());
      dir = dir.get(part);
      if (!(dir instanceof Map)) throw new Error(`${e.path} is under a file`);
    }
    dir.set(parts.at(-1), e);
  }
  const hash = (dir) => {
    // git sorts a subtree's name as if it ended with "/".
    const names = [...dir.keys()].sort((a, b) => {
      const ka = Buffer.from(dir.get(a) instanceof Map ? `${a}/` : a);
      const kb = Buffer.from(dir.get(b) instanceof Map ? `${b}/` : b);
      return Buffer.compare(ka, kb);
    });
    const body = Buffer.concat(
      names.map((name) => {
        const v = dir.get(name);
        const [mode, id] = v instanceof Map ? ["40000", hash(v)] : [v.mode, v.id];
        return Buffer.concat([Buffer.from(`${mode} ${name}\0`), Buffer.from(id, "hex")]);
      }),
    );
    return createHash("sha1").update(`tree ${body.length}\0`).update(body).digest("hex");
  };
  return hash(root);
}

function octal(h, at, length) {
  const field = h.subarray(at, at + length);
  if (field[0] & 0x80) {
    // base-256, for a size past octal's eleven digits
    let v = 0;
    for (let i = 1; i < field.length; i += 1) v = v * 256 + field[i];
    return v;
  }
  const s = field.toString("latin1").replace(/\0.*$/s, "").trim();
  return s === "" ? 0 : Number.parseInt(s, 8);
}

function paxRecords(data) {
  const out = {};
  for (let at = 0; at < data.length; ) {
    const space = data.indexOf(0x20, at);
    const length = Number(data.toString("latin1", at, space));
    if (space === -1 || !Number.isInteger(length) || length <= 0) throw new Error("a malformed pax record");
    const record = data.toString("utf8", space + 1, at + length - 1);
    const eq = record.indexOf("=");
    out[record.slice(0, eq)] = record.slice(eq + 1);
    at += length;
  }
  return out;
}

/**
 * The entries of a tar.gz as git archive writes it (ustar headers, pax extended headers):
 * { path, type: file | directory | symlink | the type flag, mode, bytes, linkname }.
 */
export function readTarGz(gz) {
  const tar = gunzipSync(gz);
  const out = [];
  let pax = {};
  for (let at = 0; ; ) {
    if (at + 512 > tar.length) throw new Error("the archive is truncated: no end-of-archive blocks");
    const h = tar.subarray(at, at + 512);
    if (h.every((b) => b === 0)) break;
    let sum = 0;
    for (let i = 0; i < 512; i += 1) sum += i >= 148 && i < 156 ? 0x20 : h[i];
    if (sum !== octal(h, 148, 8)) throw new Error(`a header's checksum does not match at offset ${at}`);
    const flag = String.fromCharCode(h[156]);
    const size = pax.size !== undefined && flag !== "x" && flag !== "g" ? Number(pax.size) : octal(h, 124, 12);
    const start = at + 512;
    if (start + size > tar.length) throw new Error("the archive is truncated inside an entry");
    const data = tar.subarray(start, start + size);
    at = start + Math.ceil(size / 512) * 512;
    if (flag === "x") {
      pax = paxRecords(data);
      continue;
    }
    if (flag === "g") continue; // git writes the commit's ID there, which a tree has none of
    const name = h.toString("utf8", 0, 100).replace(/\0.*$/s, "");
    const prefix = h.toString("latin1", 257, 262) === "ustar" ? h.toString("utf8", 345, 500).replace(/\0.*$/s, "") : "";
    const path = (pax.path ?? (prefix ? `${prefix}/${name}` : name)).replace(/\/$/, "");
    const linkname = pax.linkpath ?? h.toString("utf8", 157, 257).replace(/\0.*$/s, "");
    const type = flag === "0" || flag === "\0" ? "file" : flag === "5" ? "directory" : flag === "2" ? "symlink" : `type ${flag}`;
    out.push({ path, type, mode: octal(h, 100, 8), bytes: Buffer.from(data), linkname });
    pax = {};
  }
  return out;
}

/**
 * A directory of the archive against a git tree: it holds exactly the tree's files, each the blob
 * the tree holds, with its mode, so that the tree's ID, `wanted`, recomputes. `files` are the
 * archive's entries by path, `tree` the `git ls-tree -r` of the tree, and `whose` names it in the
 * problems ("the pinned tree", "the release's commit's tree").
 */
function treeProblems(files, prefix, tree, wanted, whose) {
  const out = [];
  const archived = [];
  const named = new Set();
  const archivedMode = (e) => (e.type === "symlink" ? "120000" : e.mode & 0o111 ? "100755" : "100644");
  const content = (e) => (e.type === "symlink" ? Buffer.from(e.linkname, "utf8") : e.bytes);
  for (const t of tree) {
    const path = `${prefix}${t.path}`;
    named.add(path);
    if (t.type !== "blob") {
      out.push(`${path} is a ${t.type} in ${whose}, whose content the archive cannot hold`);
      continue;
    }
    const e = files.get(path);
    if (!e) {
      out.push(`the archive lacks ${path}`);
      continue;
    }
    const mode = archivedMode(e);
    const id = blobId(content(e));
    if (id !== t.id) out.push(`${path} is not the blob ${t.id} ${whose} holds`);
    if (mode !== t.mode) out.push(`${path} has mode ${mode}, not the tree's ${t.mode}`);
    archived.push({ mode, id, path: t.path });
  }
  for (const [path, e] of files) {
    if (path.startsWith(prefix) && !named.has(path)) {
      out.push(`${path} is not in ${whose}`);
      archived.push({ mode: archivedMode(e), id: blobId(content(e)), path: path.slice(prefix.length) });
    }
  }
  const recomputed = archived.length > 0 ? treeId(archived) : "(nothing)";
  if (recomputed !== wanted) out.push(`the archive's ${prefix} recomputes to tree ${recomputed}, not ${whose} ${wanted}`);
  return out;
}

/**
 * What point 3 asks of the archive: its wix-<release>/ holds exactly the pinned tree's files, each
 * the blob the tree holds, with its mode, so that the tree's ID recomputes; its cyberguard-setup/
 * holds the setup's sources; and WiX's LICENSE.TXT, the theme's copy in the archive and the
 * repository's copy (`licence`) are the same bytes. `tree` is `git ls-tree -r` of the pinned tree;
 * `setupFiles` are { path under deploy/windows/, bytes }. SPEC-029 §Data contracts §2, item 5: its
 * cyberguard-<version>/ holds the release's commit's tree, `own` (`git ls-tree -r`), whose ID,
 * `ownTree`, recomputes the same way.
 */
export function verifyArchive(entries, { release, wixTree, tree, setupFiles, licence, version, ownTree, own }) {
  const wixPrefix = `wix-${release}/`;
  const setupPrefix = "cyberguard-setup/deploy/windows/";
  const ownPrefix = `cyberguard-${version}/`;
  const out = [];
  const files = new Map();
  for (const e of entries) {
    if (e.type === "directory") continue;
    if (!e.path.startsWith(wixPrefix) && !e.path.startsWith(setupPrefix) && !e.path.startsWith(ownPrefix)) {
      out.push(`${e.path} is outside ${wixPrefix}, ${ownPrefix} and cyberguard-setup/`);
      continue;
    }
    if (e.type !== "file" && e.type !== "symlink") out.push(`${e.path} is a tar ${e.type}, neither a file nor a link`);
    if (files.has(e.path)) out.push(`${e.path} is in the archive twice`);
    files.set(e.path, e);
  }

  out.push(...treeProblems(files, wixPrefix, tree, wixTree, "the pinned tree"));
  out.push(...treeProblems(files, ownPrefix, own, ownTree, "the release's commit's tree"));

  const setupNamed = new Set();
  for (const f of setupFiles) {
    const path = `${setupPrefix}${f.path}`;
    setupNamed.add(path);
    const e = files.get(path);
    if (!e) out.push(`the archive lacks ${path}`);
    else if (!e.bytes.equals(f.bytes)) out.push(`${path} is not the repository's file`);
  }
  for (const path of files.keys()) {
    if (path.startsWith(setupPrefix) && !setupNamed.has(path)) out.push(`${path} is not one of the setup's sources`);
  }

  for (const path of [`${wixPrefix}LICENSE.TXT`, `${setupPrefix}${THEME_LICENCE}`]) {
    const e = files.get(path);
    if (!e) out.push(`the archive lacks ${path}`);
    else if (!e.bytes.equals(licence)) out.push(`${path} is not byte-identical to the repository's deploy/windows/${THEME_LICENCE}`);
  }
  return [...new Set(out)];
}

/** The variables a call of git may set itself: the index and work tree of the archive's tree. */
const GIT_OWN = Object.freeze(["GIT_INDEX_FILE", "GIT_WORK_TREE"]);

/**
 * The environment git runs in for the archive (point 3): `parent` without any GIT_* variable, so
 * that none it inherits (GIT_CONFIG_PARAMETERS, GIT_CONFIG_COUNT, GIT_ALTERNATE_OBJECT_DIRECTORIES,
 * GIT_DIR, ...) reaches it; no system configuration and no global one (the null device, which Git
 * for Windows reads as such too), so that no url.insteadOf, fsck or attribute setting of the host
 * changes the fetch or the archive; then the variables the call sets itself, GIT_OWN alone.
 */
export function gitEnvironment(parent, own = {}) {
  const extra = Object.keys(own).filter((k) => !GIT_OWN.includes(k));
  if (extra.length > 0) throw new Error(`git's environment takes ${GIT_OWN.join(" and ")} alone, not ${extra.join(", ")}`);
  const env = Object.fromEntries(Object.entries(parent).filter(([k]) => !/^GIT_/i.test(k)));
  return { ...env, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null", ...own };
}

function git(args, { cwd, input, env, gitDir } = {}) {
  const r = spawnSync("git", [...(gitDir ? ["--git-dir", gitDir] : []), ...args], {
    cwd,
    input,
    env: gitEnvironment(process.env, env),
    maxBuffer: 1024 * 1024 * 1024,
  });
  if (r.error) throw r.error;
  if (r.status !== 0) throw new Error(`git ${args.join(" ")} exited ${r.status}: ${r.stderr.toString("utf8").trim()}`);
  return r.stdout;
}

/** `git ls-tree -r -z`'s entries: { mode, type, id, path }. */
function lsTree(gitDir, treeish, paths = []) {
  return git(["ls-tree", "-r", "-z", "--full-tree", treeish, "--", ...paths], { gitDir })
    .toString("utf8")
    .split("\0")
    .filter((l) => l !== "")
    .map((l) => {
      const tab = l.indexOf("\t");
      const [mode, type, id] = l.slice(0, tab).split(" ");
      return { mode, type, id, path: l.slice(tab + 1) };
    });
}

/**
 * Builds point 3's archive in `out` and verifies it, or throws naming the reason and leaves no
 * archive. `repo` is this repository's git directory (or working tree), `ref` the release's tag,
 * `version` the release's version, which names the directory that holds `ref`'s tree (SPEC-029
 * §Data contracts §2, item 5); `remote` is WiX's repository, another only in tests.
 */
export function buildArchive({ repo = REPO, ref = "HEAD", out, remote = WIX_REMOTE, version }) {
  if (!/^\d+\.\d+\.\d+$/.test(String(version))) throw new Error(`the release version ${version} is not X.Y.Z`);
  const repoDir = git(["rev-parse", "--absolute-git-dir"], { cwd: repo }).toString("utf8").trim();
  // The release's commit and the object directory that holds it, a worktree's common one included.
  const own = git(["rev-parse", "--verify", `${ref}^{commit}`], { gitDir: repoDir }).toString("utf8").trim();
  const ownObjects = git(["rev-parse", "--path-format=absolute", "--git-path", "objects"], { gitDir: repoDir }).toString("utf8").trim();
  const pinned = JSON.parse(git(["cat-file", "blob", `${ref}:deploy/windows/pins/pins.json`], { gitDir: repoDir }).toString("utf8"));
  const { wixRelease: release, wixCommit: commit, wixTree: tree } = pinned;
  if (!/^\d+\.\d+\.\d+$/.test(String(release))) throw new Error(`pins.json's wixRelease ${release} is not X.Y.Z`);
  for (const [key, id] of [
    ["wixCommit", commit],
    ["wixTree", tree],
  ]) {
    if (!/^[0-9a-f]{40}$/.test(String(id))) throw new Error(`pins.json's ${key} ${id} is not 40 lower-case hex digits`);
  }

  // The setup's sources at the ref, read before anything is fetched.
  const sources = [];
  for (const source of SETUP_SOURCES) {
    const found = lsTree(repoDir, ref, [`deploy/windows/${source}`]);
    if (found.length === 0) throw new Error(`the repository has no deploy/windows/${source} at ${ref}`);
    for (const f of found) {
      if (f.type !== "blob" || (f.mode !== "100644" && f.mode !== "100755")) throw new Error(`${f.path} at ${ref} is a ${f.mode} ${f.type}, not a file`);
      sources.push({ ...f, path: f.path.slice("deploy/windows/".length), bytes: git(["cat-file", "blob", f.id], { gitDir: repoDir }) });
    }
  }
  const licence = sources.find((s) => s.path === THEME_LICENCE)?.bytes;
  if (!licence) throw new Error(`the repository has no deploy/windows/${THEME_LICENCE} at ${ref}`);

  // The tag must name the pinned commit: an annotated tag's peeled line, else its own.
  const tagRef = `refs/tags/v${release}`;
  const advertised = new Map(
    git(["ls-remote", remote, tagRef, `${tagRef}^{}`])
      .toString("utf8")
      .split(/\r?\n/)
      .filter((l) => l !== "")
      .map((l) => l.split("\t").reverse()),
  );
  const named = advertised.get(`${tagRef}^{}`) ?? advertised.get(tagRef);
  if (!named) throw new Error(`the tag v${release} is not at ${remote}`);
  if (named !== commit) throw new Error(`the tag v${release} at ${remote} names ${named}, not the pinned ${commit}`);

  const scratch = mkdtempSync(join(tmpdir(), "cg-release-archive-"));
  const archive = join(resolve(out), `wix-${release}-source.tar.gz`);
  try {
    const wixDir = join(scratch, "wix.git");
    git(["init", "--bare", "-q", wixDir]);
    // No attribute converts or leaves out a file: these override any .gitattributes in the tree.
    mkdirSync(join(wixDir, "info"), { recursive: true });
    writeFileSync(join(wixDir, "info", "attributes"), "* -text -eol -crlf -ident -filter -diff -export-ignore -export-subst -working-tree-encoding\n");
    git([...FETCH_CHECKS, "fetch", "--quiet", "--no-tags", "--depth", "1", remote, commit], { gitDir: wixDir });
    const kind = git(["cat-file", "-t", commit], { gitDir: wixDir }).toString("utf8").trim();
    if (kind !== "commit") throw new Error(`${commit} is a ${kind}, not a commit`);
    const actualTree = git(["rev-parse", `${commit}^{tree}`], { gitDir: wixDir }).toString("utf8").trim();
    if (actualTree !== tree) throw new Error(`the commit ${commit}'s tree is ${actualTree}, not the pinned ${tree}`);

    // The release's commit is read from this repository's objects, an alternate of the archive's
    // repository, added only now so that the fetch above takes every object of WiX's tree from
    // WiX's repository, with git's checks on.
    writeFileSync(join(wixDir, "objects", "info", "alternates"), `${ownObjects}\n`);
    const ownTree = git(["rev-parse", `${own}^{tree}`], { gitDir: wixDir }).toString("utf8").trim();

    // One tree: the commit's under wix-<release>/, the setup's sources under cyberguard-setup/,
    // the release's commit's tree under cyberguard-<version>/, built in an index of its own.
    // read-tree asks for a work tree, an empty one it never writes.
    const index = { GIT_INDEX_FILE: join(scratch, "index"), GIT_WORK_TREE: join(scratch, "empty") };
    mkdirSync(index.GIT_WORK_TREE);
    git(["read-tree", `--prefix=wix-${release}/`, commit], { gitDir: wixDir, env: index });
    git(["read-tree", `--prefix=cyberguard-${version}/`, own], { gitDir: wixDir, env: index });
    for (const s of sources) {
      const id = git(["hash-object", "-w", "--no-filters", "--stdin"], { gitDir: wixDir, input: s.bytes }).toString("utf8").trim();
      if (id !== s.id) throw new Error(`deploy/windows/${s.path} hashed to ${id}, not its blob ${s.id}`);
      git(["update-index", "--add", "--cacheinfo", `${s.mode},${id},cyberguard-setup/deploy/windows/${s.path}`], { gitDir: wixDir, env: index });
    }
    const combined = git(["write-tree"], { gitDir: wixDir, env: index }).toString("utf8").trim();

    mkdirSync(dirname(archive), { recursive: true });
    git(["-c", "core.autocrlf=false", "-c", "core.eol=lf", "archive", "--format=tar.gz", "-o", archive, combined], { gitDir: wixDir });

    const pinnedTree = lsTree(wixDir, tree);
    const ownEntries = lsTree(wixDir, ownTree);
    const problems = verifyArchive(readTarGz(readFileSync(archive)), {
      release,
      wixTree: tree,
      tree: pinnedTree,
      setupFiles: sources.map((s) => ({ path: s.path, bytes: s.bytes })),
      licence,
      version,
      ownTree,
      own: ownEntries,
    });
    if (problems.length > 0) throw new Error(`the archive is refused: ${problems.join("; ")}`);
    return {
      archive,
      release,
      commit,
      tree,
      wixFiles: pinnedTree.length,
      setupFiles: sources.length,
      version,
      own,
      ownTree,
      ownFiles: ownEntries.length,
      size: statSync(archive).size,
    };
  } catch (e) {
    rmSync(archive, { force: true });
    throw e;
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

// --- The command --------------------------------------------------------------------------

/** SPEC-029 §Data contracts §1: the release's asset name of the Windows notices, which the MSI installs as THIRD-PARTY-NOTICES.txt. */
export const noticesAssetName = (version) => `cyberguard-agent-${version}-x64-third-party-notices.txt`;

/**
 * The release's names of the Windows assets for a version (SPEC-024 §Data contracts §1, point 3,
 * the Amendment 2026-11-19, point 11's cg-setup asset, and SPEC-029 §Data contracts §1's notices).
 */
export function assetNames(version, release) {
  return {
    exe: `cg-agent-${version}-x86_64-pc-windows-msvc.exe`,
    cgSetup: `cg-setup-${version}-x86_64-pc-windows-msvc.exe`,
    msi: `cyberguard-agent-${version}-x64.msi`,
    setup: `cyberguard-agent-${version}-x64-setup.exe`,
    archive: `wix-${release}-source.tar.gz`,
    notices: noticesAssetName(version),
  };
}

/**
 * The variables no build step inherits (point 1): each one would change what cargo, rustc or
 * MSBuild builds or where it reads or writes it, so a release built in an environment that sets one
 * would not be the build of the tag. RUSTFLAGS and its kin replace .cargo/config.toml's static C
 * runtime; a wrapper runs other code as the compiler; a target or target directory moves the
 * executables the build copies; CgInjectFailure is the MSI's test-build define; the Custom*Targets
 * import a file into every MSBuild project; NUGET_PACKAGES moves the packages verify-pins checks.
 */
export const SCRUBBED_VARIABLES = Object.freeze([
  "RUSTFLAGS",
  "CARGO_ENCODED_RUSTFLAGS",
  "CARGO_BUILD_RUSTFLAGS",
  "RUSTC_WRAPPER",
  "RUSTC_WORKSPACE_WRAPPER",
  "CARGO_BUILD_RUSTC_WRAPPER",
  "CARGO_TARGET_DIR",
  "CARGO_BUILD_TARGET",
  "CARGO_BUILD_TARGET_DIR",
  "CgInjectFailure",
  "CustomBeforeMicrosoftCommonTargets",
  "CustomAfterMicrosoftCommonTargets",
  "NUGET_PACKAGES",
]);

/**
 * A build step's environment: `parent` without SCRUBBED_VARIABLES, matched without regard to case
 * as Windows and MSBuild read names, dotnet's opt-outs, then the step's own variables.
 */
export function buildEnvironment(parent, own = {}) {
  const scrubbed = new Set(SCRUBBED_VARIABLES.map((v) => v.toUpperCase()));
  const env = Object.fromEntries(Object.entries(parent).filter(([k]) => !scrubbed.has(k.toUpperCase())));
  return { ...env, DOTNET_CLI_TELEMETRY_OPTOUT: "1", DOTNET_NOLOGO: "1", ...own };
}

/** The paths of the repository the build reads, which must be as the commit holds them. */
export const BUILD_INPUTS = Object.freeze(["deploy/windows", "agent", "Cargo.toml", "Cargo.lock", ".cargo", "rust-toolchain.toml"]);

/** The paths `git status --porcelain` lists (`XY path`, or `XY from -> to` for a rename). */
export function statusPaths(porcelain) {
  return porcelain
    .split(/\r?\n/)
    .filter((l) => l.trim() !== "")
    .map((l) => l.slice(3));
}

/** The build's inputs are clean: `git status --porcelain --untracked-files=all -- BUILD_INPUTS` printed nothing. */
export function cleanTreeProblems(porcelain) {
  const paths = statusPaths(porcelain);
  return paths.length === 0 ? [] : [`the repository is not clean where the build reads it: ${paths.join(", ")}`];
}

/** The status of `repo`'s build inputs, read with git as the archive runs it. */
export function repositoryProblems(repo = REPO) {
  return cleanTreeProblems(git(["status", "--porcelain", "--untracked-files=all", "--", ...BUILD_INPUTS], { cwd: repo }).toString("utf8"));
}

/** A directory the build starts from is empty; `entries` are its names. */
export function emptyDirectoryProblems(what, dir, entries) {
  return entries.length === 0 ? [] : [`${what} ${dir} is not empty: ${[...entries].sort().join(", ")}`];
}

/** The output directory holds the six assets and nothing else. */
export function outputProblems(dir, entries, names) {
  const expected = Object.values(names);
  const missing = expected.filter((n) => !entries.includes(n));
  const extra = entries.filter((n) => !expected.includes(n));
  return [
    ...(missing.length > 0 ? [`${dir} lacks ${missing.join(", ")}`] : []),
    ...(extra.length > 0 ? [`${dir} holds ${extra.sort().join(", ")} beside the six assets`] : []),
  ];
}

/** The licence report carries WiX's LICENSE.TXT, the theme's copy (point 4), line endings aside. */
export function reportProblems(report, text, licence) {
  const lf = (s) => s.replaceAll("\r\n", "\n");
  return lf(text).includes(lf(licence)) ? [] : [`the licence report ${report} does not carry WiX's LICENSE.TXT (deploy/windows/${THEME_LICENCE})`];
}

/**
 * What the build refuses before it builds anything, every problem listed: `out` and `work` (made
 * when absent) not empty; the licence report, when one is given, without WiX's LICENSE.TXT; and
 * `repo` not clean where the build reads it.
 */
export function preflightProblems({ out, work, report, repo = REPO }) {
  mkdirSync(out, { recursive: true });
  mkdirSync(work, { recursive: true });
  const licence = () => readFileSync(join(WINDOWS, ...THEME_LICENCE.split("/")), "utf8");
  return [
    ...emptyDirectoryProblems("the output directory", out, readdirSync(out)),
    ...emptyDirectoryProblems("the work directory", work, readdirSync(work)),
    ...(report === undefined ? [] : reportProblems(resolve(report), readFileSync(resolve(report), "utf8"), licence())),
    ...repositoryProblems(repo),
  ];
}

/**
 * Point 1's build as data: the ordered steps, each `{ name, command, args, cwd, env }` run in
 * buildEnvironment, or `{ name, copy: { from, to } }`, with `out` and `work` resolved to absolute
 * paths first, since MSBuild resolves a relative property against the project's directory. The pins
 * and the EULA ID are checked before WiX builds anything; cargo builds the agent alone, whose
 * executable is taken at once, and then cg-setup, so that no feature cg-setup asks of a shared
 * crate reaches the released agent; cg-setup.exe is copied twice at once, the one the setup carries
 * into `work` and the cg-setup asset into `out` (the Amendment 2026-11-19, point 11); the notices
 * are written into `out` as their asset, which the MSI installs (SPEC-029 §Data contracts §1); the
 * MSI is built with the test build's define empty.
 */
export function releaseSteps({ version, out, work, wixRelease }) {
  const names = assetNames(version, wixRelease);
  const outDir = resolve(out);
  const workDir = resolve(work);
  const exe = join(outDir, names.exe);
  const msi = join(outDir, names.msi);
  const setup = join(outDir, names.setup);
  const setupExe = join(workDir, "cg-setup.exe");
  const setupAsset = join(outDir, names.cgSetup);
  const notices = join(outDir, names.notices);
  const msiOut = join(workDir, "msi");
  const setupOut = join(workDir, "setup");
  const release = { CG_RELEASE_VERSION: version };
  const run = (name, command, args, cwd, env = {}) => ({ name, command, args, cwd, env });
  const copy = (name, from, to) => ({ name, copy: { from, to } });
  const verifyPins = join(WINDOWS, "pins", "verify-pins.mjs");
  const steps = [
    run("the pinned packages", "dotnet", ["restore", join(WINDOWS, "pins", "Pins.csproj")], WINDOWS),
    run("the packages' hashes", process.execPath, [verifyPins], WINDOWS),
    run("the wix tool", "dotnet", ["tool", "restore"], WINDOWS),
    run("the tool's build and EULA ID", process.execPath, [verifyPins, "--tool"], WINDOWS),
    run("cg-agent", "cargo", ["build", "--release", "--locked", "-p", "cg-agent"], REPO, release),
    copy("the agent's executable", join(REPO, "target", "release", "cg-agent.exe"), exe),
    run("cg-setup", "cargo", ["build", "--release", "--locked", "-p", "cg-setup"], REPO, release),
    copy("cg-setup.exe", join(REPO, "target", "release", "cg-setup.exe"), setupExe),
    copy("the cg-setup asset", join(REPO, "target", "release", "cg-setup.exe"), setupAsset),
    run("the Windows notices", process.execPath, [join(REPO, ".github", "scripts", "windows-notices.mjs"), "--version", version, "--out", notices], REPO),
    run(
      "the MSI",
      "dotnet",
      [
        "build",
        "--no-incremental",
        join(WINDOWS, "msi", "CyberGuardAgent.wixproj"),
        "-c",
        "Release",
        `-p:AgentExe=${exe}`,
        `-p:NoticesFile=${notices}`,
        "-p:CgInjectFailure=",
        `-p:OutputPath=${msiOut}${sep}`,
      ],
      WINDOWS,
      release,
    ),
    copy("the MSI asset", join(msiOut, names.msi), msi),
    run(
      "the setup",
      "dotnet",
      ["build", "--no-incremental", join(WINDOWS, "bundle", "CyberGuardSetup.wixproj"), "-c", "Release", `-p:Msi=${msi}`, `-p:SetupExe=${setupExe}`, `-p:OutputPath=${setupOut}${sep}`],
      WINDOWS,
      release,
    ),
    copy("the setup asset", join(setupOut, names.setup), setup),
  ];
  return { names, out: outDir, work: workDir, exe, msi, setup, setupExe, setupAsset, notices, steps };
}

/** Runs a step of the build, its output through; a failure ends the build, naming the step. */
function runStep(s) {
  process.stdout.write(`--- ${s.name}\n`);
  if (s.copy) {
    copyFileSync(s.copy.from, s.copy.to);
    return;
  }
  const r = spawnSync(s.command, s.args, { cwd: s.cwd, env: buildEnvironment(process.env, s.env), stdio: "inherit", shell: false });
  if (r.status !== 0) throw new Error(`${s.name} failed: ${r.error?.message ?? `exit ${r.status}`}`);
}

function refuse(problems) {
  if (problems.length > 0) throw new Error(problems.join("; "));
}

/**
 * Point 1: the six Windows assets made from this checkout in one run, into `out`, and nothing else
 * there. Before anything is built: `out` and `work` are empty, the licence report, when one is
 * given, carries WiX's LICENSE.TXT (point 4), and the build's inputs are clean. Then releaseSteps,
 * point 2's, the Amendment 2026-11-19, point 11's, the Amendment 2026-12-05 (third)'s and SPEC-029's
 * checks, the pinned packages read from the default folder its restores wrote, and point 3's
 * archive, whose LICENSE.TXT is the theme's copy; and `out` holds the six assets alone.
 */
export function buildRelease({ version, out, work, report }) {
  const plan = releaseSteps({ version, out, work, wixRelease: pins().wixRelease });
  refuse(preflightProblems({ out: plan.out, work: plan.work, report }));
  process.stdout.write(`PASS the output and work directories are empty${report === undefined ? "" : ", the licence report carries WiX's LICENSE.TXT"}, and the repository is clean in ${BUILD_INPUTS.join(", ")}\n`);

  for (const s of plan.steps) runStep(s);

  process.stdout.write("--- the checks\n");
  const results = check({ version, exe: plan.exe, msi: plan.msi, setup: plan.setup, setupExe: plan.setupExe, setupAsset: plan.setupAsset, notices: plan.notices });
  for (const r of results) process.stdout.write(r.problems.length === 0 ? `PASS ${r.check}\n` : `FAIL ${r.check}: ${r.problems.join("; ")}\n`);
  const failed = results.filter((r) => r.problems.length > 0);
  if (failed.length > 0) throw new Error(`${failed.length} of ${results.length} checks failed`);

  process.stdout.write("--- the source archive\n");
  buildArchive({ ref: "HEAD", out: plan.out, version });
  process.stdout.write("PASS the source archive is the pinned tree, the setup's sources and the commit's tree\n");
  refuse(outputProblems(plan.out, readdirSync(plan.out), plan.names));
  return { names: plan.names, out: plan.out };
}

function arg(name) {
  const i = process.argv.indexOf(name);
  return i === -1 ? undefined : process.argv[i + 1];
}

// Run as a command, by whatever path: the loader resolves links in its own URL.
if (process.argv[1] && fileURLToPath(import.meta.url) === realpathSync(resolve(process.argv[1]))) {
  const command = process.argv[2];
  if (command === "check") {
    const options = {
      version: arg("--version"),
      exe: arg("--exe"),
      msi: arg("--msi"),
      setup: arg("--setup"),
      setupExe: arg("--setup-exe"),
      setupAsset: arg("--setup-asset"),
      notices: arg("--notices"),
    };
    const packages = arg("--packages");
    if (!/^\d+\.\d+\.\d+$/.test(options.version ?? "") || Object.values(options).some((v) => !v) || (process.argv.includes("--packages") && !packages)) {
      process.stderr.write(
        "usage: release-windows.mjs check --version X.Y.Z --exe <cg-agent.exe> --msi <msi> --setup <setup.exe> --setup-exe <cg-setup.exe> --setup-asset <cg-setup-X.Y.Z-x86_64-pc-windows-msvc.exe> --notices <cyberguard-agent-X.Y.Z-x64-third-party-notices.txt> [--packages <nuget global packages folder>]\n",
      );
      process.exit(2);
    }
    const results = check(packages === undefined ? options : { ...options, packages });
    for (const r of results) process.stdout.write(r.problems.length === 0 ? `PASS ${r.check}\n` : `FAIL ${r.check}: ${r.problems.join("; ")}\n`);
    const failed = results.filter((r) => r.problems.length > 0).length;
    process.stdout.write(failed === 0 ? `release check: all ${results.length} checks passed\n` : `release check: ${failed} of ${results.length} checks failed\n`);
    process.exit(failed === 0 ? 0 : 1);
  } else if (command === "archive") {
    const out = arg("--out");
    const version = arg("--version");
    if (!out || !/^\d+\.\d+\.\d+$/.test(version ?? "")) {
      process.stderr.write("usage: release-windows.mjs archive --out <dir> --version X.Y.Z [--ref <ref>]\n");
      process.exit(2);
    }
    try {
      const r = buildArchive({ ref: arg("--ref") ?? "HEAD", out, version });
      const digest = sha256(readFileSync(r.archive));
      process.stdout.write(
        `archive: ${r.archive}: wix-${r.release}/ is the tree ${r.tree} of ${r.commit} (${r.wixFiles} files), with ${r.setupFiles} setup sources; cyberguard-${r.version}/ is the tree ${r.ownTree} of ${r.own} (${r.ownFiles} files); ${r.size} bytes, sha256 ${digest}\n`,
      );
    } catch (e) {
      process.stderr.write(`archive refused: ${e instanceof Error ? e.message : String(e)}\n`);
      process.exit(1);
    }
  } else if (command === "build") {
    const options = { version: arg("--version"), out: arg("--out"), work: arg("--work"), report: arg("--report") };
    if (!/^\d+\.\d+\.\d+$/.test(options.version ?? "") || !options.out || !options.work) {
      process.stderr.write("usage: release-windows.mjs build --version X.Y.Z --out <dir> --work <dir> [--report <licences.md>]\n");
      process.exit(2);
    }
    try {
      const r = buildRelease(options);
      process.stdout.write(`release build: ${Object.values(r.names).join(", ")} in ${r.out}\n`);
    } catch (e) {
      process.stderr.write(`release build refused: ${e instanceof Error ? e.message : String(e)}\n`);
      process.exit(1);
    }
  } else {
    process.stderr.write("usage: release-windows.mjs check ... | archive --out <dir> [--ref <ref>] | build --version X.Y.Z --out <dir> --work <dir>\n");
    process.exit(2);
  }
}
