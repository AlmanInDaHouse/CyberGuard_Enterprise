#!/usr/bin/env node
// SPEC-029 §Data contracts §1 and §2 (debt #130): the Windows notices, THIRD-PARTY-NOTICES.txt,
// which the MSI installs beside cg-agent.exe, the setup carries inside its MSI, and the release
// publishes as cyberguard-agent-X.Y.Z-x64-third-party-notices.txt. Its inputs are the tree and what
// the tree pins: the runtime crates of cg-agent and cg-setup by Cargo.lock (the licence check's set,
// check-licences.mjs), the Rust toolchain by rust-toolchain.toml, WiX's packages by
// deploy/windows/pins/pins.json, read from the default nuget folder as the release's checks read
// them (or --packages). The same tree and version write the same bytes: UTF-8, LF line endings,
// each text given once and referred to wherever it is carried.
//
//   node .github/scripts/windows-notices.mjs --version X.Y.Z --out <file> [--packages <dir>]
//
// It fails, writing nothing, on a crate with neither a licence or notice file nor its declared
// licence's standard text in .github/scripts/licence-texts/, on a text that is not UTF-8, and on a
// toolchain or a WiX package other than the pinned ones.
import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, realpathSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { AGENT_TARGET, runtimeCrates } from "./check-licences.mjs";
import { BURN_ENTRY, defaultPackagesFolder, noticesAssetName, readPinnedPackage, readVersionInfo } from "./release-windows.mjs";

export { noticesAssetName };

const REPO = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const NL = String.fromCharCode(10);

/** The repository, whose releases page the WiX section names (docs/operations/install.md names it too). */
export const REPOSITORY = "https://github.com/AlmanInDaHouse/CyberGuard_Enterprise";

/** A crate's licence and notice files, by the start of their names (§1, item 2). */
export const NOTICE_FILES = /^(LICEN[CS]E|COPYING|NOTICE|COPYRIGHT)/i;

/** The engine's own version fields the WiX section gives as the pinned burn.exe carries them (§2, item 4). */
export const ENGINE_FIELDS = Object.freeze(["CompanyName", "ProductName", "FileDescription", "LegalCopyright"]);

/** A text as the file gives it: UTF-8, a leading byte order mark dropped, line endings LF; a file that is not UTF-8 is refused. */
export function normalizedText(bytes, what) {
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new Error(`${what} is not valid UTF-8`);
  }
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
  return text.replace(/\r\n?/g, NL);
}

/** A crate's licence and notice files in its package directory, by name, sorted. */
export function crateNoticeFiles(dir) {
  return readdirSync(dir)
    .filter((name) => NOTICE_FILES.test(name) && statSync(join(dir, name)).isFile())
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

/** The licence identifiers an SPDX expression names, exceptions aside. */
export function licenceIds(expression) {
  const tokens = String(expression ?? "")
    .replace(/[()]/g, " ")
    .split(/\s+/)
    .filter((t) => t !== "");
  const ids = [];
  for (let i = 0; i < tokens.length; i += 1) {
    if (tokens[i] === "AND" || tokens[i] === "OR") continue;
    if (tokens[i] === "WITH") {
      i += 1;
      continue;
    }
    for (const id of tokens[i].split("/")) if (!ids.includes(id)) ids.push(id);
  }
  return ids;
}

/** A version's numeric parts compared, then its text: a deterministic order of crates of one name. */
function compareVersions(a, b) {
  const pa = a.split(/[.+-]/);
  const pb = b.split(/[.+-]/);
  for (let i = 0; i < Math.max(pa.length, pb.length); i += 1) {
    const [x, y] = [pa[i] ?? "", pb[i] ?? ""];
    const [nx, ny] = [Number(x), Number(y)];
    if (x !== y) return Number.isInteger(nx) && Number.isInteger(ny) && x !== "" && y !== "" ? nx - ny : x < y ? -1 : 1;
  }
  return 0;
}

/** HTML's text: its tags left out and its entities read. */
function htmlCharacters(html) {
  const entities = { lt: "<", gt: ">", amp: "&", quot: '"', apos: "'", nbsp: " " };
  return html.replace(/<[^>]*>/g, "").replace(/&(#x[0-9a-fA-F]+|#[0-9]+|[a-z]+);/g, (all, ref) => {
    if (ref.startsWith("#x")) return String.fromCodePoint(Number.parseInt(ref.slice(2), 16));
    if (ref.startsWith("#")) return String.fromCodePoint(Number.parseInt(ref.slice(1), 10));
    return entities[ref] ?? all;
  });
}

/** The text of a block of HTML prose: its tags left out, its entities read, trailing spaces and runs of blank lines collapsed. */
export function htmlText(html) {
  return htmlCharacters(html)
    .split(NL)
    .map((l) => l.replace(/\s+$/, ""))
    .join(NL)
    .replace(/\n{3,}/g, NL + NL)
    .trim();
}

/**
 * The text of the toolchain's COPYRIGHT-library.html: its prose, and each <pre> block a text of its
 * own, its lines kept as they are and only its ends trimmed, in order.
 */
export function copyrightParts(html) {
  const pieces = normalizedText(Buffer.from(html, "utf8"), "COPYRIGHT-library.html").split(/<pre[^>]*>([^]*?)<\/pre>/);
  return pieces.map((piece, i) => (i % 2 === 0 ? { prose: htmlText(piece) } : { text: htmlCharacters(piece).replace(/^\n+/, "").replace(/\s+$/, "") }));
}

const rule = (title) => `${"=".repeat(78)}${NL}${title}${NL}${"=".repeat(78)}`;
const textHeading = (id) => `---------- [${id}] ----------`;

/**
 * The file, from its inputs: `crates` ({ name, version, licence, files: [{ name, text }] }),
 * `rust` ({ version, copyright: copyrightParts, licences: [{ name, text }] }), `wix` ({ release,
 * commit, licence, eula, engine: { CompanyName, ... }, archive }), CyberGuard's `licence` and
 * `notice`, and the `version` the build writes it for. Each text is given once, where it is first
 * carried, as [Tn], and referred to by that name everywhere else.
 */
export function windowsNotices({ version, licence, notice, crates, rust, wix }) {
  const ids = new Map();
  const ref = (text) => {
    let id = ids.get(text);
    const fresh = id === undefined;
    if (fresh) {
      id = `T${ids.size + 1}`;
      ids.set(text, id);
    }
    return { id, fresh };
  };
  const out = [];
  const texts = (fresh) => {
    for (const [id, text] of fresh) out.push("", textHeading(id), text.replace(/\n+$/, ""));
  };

  out.push(
    `CyberGuard ${version}: third-party notices for the Windows binaries`,
    "",
    `This file names the third-party software that cg-agent.exe, cg-setup.exe, the agent's MSI and its`,
    `setup carry, with the texts of their licences and notices. The release's build of CyberGuard`,
    `${version} wrote it (.github/scripts/windows-notices.mjs). The MSI installs it beside cg-agent.exe,`,
    `the setup carries it inside its MSI, and the release publishes it as`,
    `${noticesAssetName(version)}. A text carried by more than one component is given once, as`,
    "[Tn], and referred to by that name.",
    "",
    rule("1. CyberGuard"),
    "",
    "CyberGuard's LICENSE:",
    "",
    licence.replace(/\n+$/, ""),
    "",
    "CyberGuard's NOTICE:",
    "",
    notice.replace(/\n+$/, ""),
    "",
    rule("2. Rust crates in cg-agent.exe and cg-setup.exe"),
    "",
    `${crates.length} crates, each with its declared licence and its licence and notice files:`,
    "",
  );
  const sorted = [...crates].sort((a, b) => (a.name !== b.name ? (a.name < b.name ? -1 : 1) : compareVersions(a.version, b.version)));
  const fresh = [];
  for (const c of sorted) {
    const files = c.files.map((f) => {
      const r = ref(f.text);
      if (r.fresh) fresh.push([r.id, f.text]);
      return `${f.name} [${r.id}]`;
    });
    out.push(`${c.name} ${c.version} (${c.licence}): ${files.join(", ")}`);
  }
  texts(fresh);

  out.push("", rule("3. The Rust standard library"), "", `cg-agent.exe and cg-setup.exe are built with Rust ${rust.version}, whose standard library they carry. The toolchain's`);
  out.push("COPYRIGHT-library.html reads:", "");
  const rustFresh = [];
  for (const part of rust.copyright) {
    if (part.prose !== undefined) {
      if (part.prose !== "") out.push(part.prose, "");
      continue;
    }
    const r = ref(part.text);
    if (r.fresh) rustFresh.push([r.id, part.text]);
    out.push(`[${r.id}]`, "");
  }
  out.push("The licences' texts the toolchain carries (share/doc/rust/licenses):", "");
  for (const l of rust.licences) {
    const r = ref(l.text);
    if (r.fresh) rustFresh.push([r.id, l.text]);
    out.push(`${l.name} [${r.id}]`);
  }
  texts(rustFresh);

  out.push(
    "",
    rule("4. The C runtime"),
    "",
    "cg-agent.exe and cg-setup.exe link Microsoft's Visual C++ runtime statically (.cargo/config.toml).",
    "It is distributed under the terms of the Microsoft Visual Studio licence for distributable code.",
    "",
    rule("5. WiX Toolset"),
    "",
    `The setup, cyberguard-agent-${version}-x64-setup.exe, is built with WiX Toolset ${wix.release}, commit`,
    `${wix.commit}. As a file, the setup is distributed under the Microsoft Reciprocal License`,
    "(MS-RL), whose text WiX's LICENSE.TXT gives below. It carries these files of WiX:",
    "",
    "- Burn's engine, which is the setup's own executable: its code unmodified, its version resource the setup's;",
    "- the standard bootstrapper application, wixstdba.exe, and its logo.png, unmodified;",
    "- the theme, thm.xml and thm.wxl, modified from WiX's HyperlinkTheme files.",
    "",
    `Its source is the release's source archive, ${wix.archive}, published with the release at`,
    `${REPOSITORY}/releases/tag/v${version}. The archive holds WiX's tree at that commit under`,
    `wix-${wix.release}/, the setup's own sources under cyberguard-setup/, and the tree of the release's commit`,
    `under cyberguard-${version}/, the source of everything the setup carries: cg-agent, cg-setup, and the`,
    "MSI's and the setup's sources.",
    "",
    "This file is the setup's notice: the MSI the setup carries installs it beside cg-agent.exe, and the",
    "setup's first page names it.",
    "",
    "Burn's engine, as the pinned burn.exe carries it, reads in its version resource, kept here as",
    "attribution:",
    "",
    ...ENGINE_FIELDS.map((k) => `  ${k}: ${wix.engine[k]}`),
    "",
    "The setup's version resource names CyberGuard in their place; its LegalCopyright keeps WiX's line.",
    "",
    "WiX's LICENSE.TXT, its copyright line and MS-RL's text:",
    "",
    wix.licence.replace(/\n+$/, ""),
    "",
    "The Open Source Maintenance Fee End User License Agreement, OSMFEULA.txt, as WiX's packages carry it:",
    "",
    wix.eula.replace(/\n+$/, ""),
    "",
  );
  return out.join(NL);
}

/** A crate's files, or its declared licence's standard texts when it carries none (§1, *A crate with no such file*). */
export function crateTexts(crate, dir, standardTexts) {
  const names = crateNoticeFiles(dir);
  if (names.length > 0) return names.map((name) => ({ name, text: normalizedText(readFileSync(join(dir, name)), `${crate.name} ${crate.version}'s ${name}`) }));
  const ids = licenceIds(crate.license);
  const missing = ids.filter((id) => !existsSync(join(standardTexts, `${id}.txt`)));
  if (ids.length === 0 || missing.length > 0) {
    throw new Error(`${crate.name} ${crate.version} carries no licence or notice file, and .github/scripts/licence-texts/ has no standard text for ${missing.join(", ") || "its licence"}`);
  }
  return ids.map((id) => ({ name: `the standard text of ${id}`, text: normalizedText(readFileSync(join(standardTexts, `${id}.txt`)), `licence-texts/${id}.txt`) }));
}

/** The pinned packages' OSMFEULA.txt: one text, the same in each (§2, item 3). */
export function eulaText(packages) {
  const texts = new Set(packages.map((p) => p.read("OSMFEULA.txt").toString("latin1")));
  if (texts.size !== 1) throw new Error(`the pinned packages carry ${texts.size} different OSMFEULA.txt`);
  return normalizedText(Buffer.from([...texts][0], "latin1"), "OSMFEULA.txt");
}

/** The file's inputs, read from the repository, the toolchain and the pinned packages. */
export function gatherInputs({ version, packages = defaultPackagesFolder(), repo = REPO }) {
  const metadata = JSON.parse(
    execFileSync("cargo", ["metadata", "--locked", "--format-version", "1", "--manifest-path", join(repo, "Cargo.toml"), "--filter-platform", AGENT_TARGET], {
      cwd: repo,
      encoding: "utf8",
      maxBuffer: 256 * 1024 * 1024,
    }),
  );
  const standardTexts = join(repo, ".github", "scripts", "licence-texts");
  const crates = runtimeCrates(metadata).map((p) => ({
    name: p.name,
    version: p.version,
    licence: p.license ?? (p.license_file ? `see ${p.license_file}` : "Unknown"),
    files: crateTexts(p, dirname(p.manifest_path), standardTexts),
  }));

  // The toolchain rust-toolchain.toml pins, by its version.
  const channel = /^\s*channel\s*=\s*"([^"]+)"/m.exec(readFileSync(join(repo, "rust-toolchain.toml"), "utf8"))?.[1];
  const rustc = execFileSync("rustc", ["--version"], { cwd: repo, encoding: "utf8" }).trim();
  if (!channel || !rustc.startsWith(`rustc ${channel} `)) throw new Error(`the toolchain is ${rustc}, not the pinned ${channel}`);
  const sysroot = execFileSync("rustc", ["--print", "sysroot"], { cwd: repo, encoding: "utf8" }).trim();
  const doc = join(sysroot, "share", "doc", "rust");
  const licences = readdirSync(join(doc, "licenses"))
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
    .map((name) => ({ name, text: normalizedText(readFileSync(join(doc, "licenses", name)), `the toolchain's licenses/${name}`) }));

  const pins = JSON.parse(readFileSync(join(repo, "deploy", "windows", "pins", "pins.json"), "utf8"));
  const pinned = pins.packages.map((p) => readPinnedPackage(p.id, packages, pins));
  const burn = readVersionInfo(readPinnedPackage("wix", packages, pins).read(BURN_ENTRY));
  const engine = Object.fromEntries(ENGINE_FIELDS.map((k) => [k, burn.strings[k]]));
  const absent = ENGINE_FIELDS.filter((k) => !engine[k]);
  if (absent.length > 0) throw new Error(`the pinned burn.exe's version resource has no ${absent.join(", ")}`);

  return {
    version,
    licence: normalizedText(readFileSync(join(repo, "LICENSE")), "LICENSE"),
    notice: normalizedText(readFileSync(join(repo, "NOTICE")), "NOTICE"),
    crates,
    rust: { version: channel, copyright: copyrightParts(readFileSync(join(doc, "COPYRIGHT-library.html"), "utf8")), licences },
    wix: {
      release: pins.wixRelease,
      commit: pins.wixCommit,
      licence: normalizedText(readFileSync(join(repo, "deploy", "windows", "bundle", "theme", "LICENSE.TXT")), "WiX's LICENSE.TXT"),
      eula: eulaText(pinned),
      engine,
      archive: `wix-${pins.wixRelease}-source.tar.gz`,
    },
  };
}

/**
 * Writes the file for `version` to `out` and returns its path: what the release's build, package-ci's
 * builds and the local gate's matrices give the MSI's build (§1, *Inside the package*).
 */
export function writeNotices(version, out, packages = defaultPackagesFolder()) {
  const text = windowsNotices(gatherInputs({ version, packages }));
  writeFileSync(resolve(out), text, "utf8");
  return resolve(out);
}

function arg(name) {
  const i = process.argv.indexOf(name);
  return i === -1 ? undefined : process.argv[i + 1];
}

// Run as a command, by whatever path: the loader resolves links in its own URL.
if (process.argv[1] && fileURLToPath(import.meta.url) === realpathSync(resolve(process.argv[1]))) {
  const version = arg("--version");
  const out = arg("--out");
  if (!/^\d+\.\d+\.\d+$/.test(version ?? "") || !out || (process.argv.includes("--packages") && !arg("--packages"))) {
    process.stderr.write("usage: windows-notices.mjs --version X.Y.Z --out <file> [--packages <nuget global packages folder>]\n");
    process.exit(2);
  }
  try {
    const packages = arg("--packages");
    const file = packages === undefined ? writeNotices(version, out) : writeNotices(version, out, packages);
    process.stdout.write(`windows notices: ${file}, ${statSync(file).size} bytes\n`);
  } catch (e) {
    process.stderr.write(`windows notices refused: ${e instanceof Error ? e.message : String(e)}\n`);
    process.exit(1);
  }
}
