#!/usr/bin/env node
// SPEC-029 §Data contracts §3 and notices_ac_005 (debt #130): the proxy's THIRD-PARTY-NOTICES, which
// name each Go module Caddy's binary is built from with the texts of the licence and notice files at
// its root, and Go's standard library with its licence's text.
//
//   node .github/scripts/proxy-notices.mjs fetch --build-info <file> [--out <dir>]
//
// reads `caddy build-info`'s output for the pinned proxy image's binary (`docker run --rm
// --entrypoint caddy <image> build-info`), fetches each module's archive from the Go module proxy
// (proxy.golang.org), checks it against the hash the binary records (Go's h1), and writes the files
// at its root, as UTF-8 with LF line endings, under <dir>/modules/<escaped path>@<version>/, with the binary's list as
// <dir>/modules.txt; and Go's standard library's LICENSE, from the toolchain module of the binary's
// Go version, checked against the checksum database's hash, as <dir>/go/LICENSE. <dir> is
// deploy/docker/proxy/notices. The main module, `caddy (devel)`, the stub Caddy's builder writes,
// has no version or hash and is skipped; Caddy itself is the dependency
// github.com/caddyserver/caddy/v2. A run by hand, whose files are committed and reviewed: the
// image's build fetches nothing.
//
//   node .github/scripts/proxy-notices.mjs render [--out <file>]
//
// writes the proxy's THIRD-PARTY-NOTICES (deploy/docker/proxy/THIRD-PARTY-NOTICES) from the
// committed files, the same bytes for the same files.
import { createHash } from "node:crypto";
import { mkdirSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { readZip } from "./release-windows.mjs";
import { normalizedText } from "./windows-notices.mjs";

const REPO = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const PROXY = join(REPO, "deploy", "docker", "proxy");
const NL = String.fromCharCode(10);

/** The Go module proxy and the checksum database the fetch reads. */
export const GOPROXY = "https://proxy.golang.org";
export const GOSUMDB = "https://sum.golang.org";

/** A module's licence and notice files, by the start of their names, at its root: SPEC-029 §1's, and Go's PATENTS. */
export const MODULE_NOTICE_FILES = /^(LICEN[CS]E|COPYING|NOTICE|COPYRIGHT|PATENTS)/i;

/**
 * The binary's build information, as `caddy build-info` prints it: its Go version and its
 * dependencies, each with its path, version and h1 hash. A replaced module, a dependency without a
 * hash, or no dependency at all is refused: what the proxy serves for it would not be the binary's.
 */
export function parseBuildInfo(text) {
  let go;
  const modules = [];
  for (const line of text.split(/\r?\n/)) {
    const fields = line.split("\t");
    if (fields[0] === "go") go = fields[1];
    else if (fields[0] === "=>") throw new Error(`the build information has a replaced module: ${line}`);
    else if (fields[0] === "dep") {
      const [, path, version, sum] = fields;
      if (!sum?.startsWith("h1:")) throw new Error(`the module ${path}@${version} has no hash in the build information`);
      modules.push({ path, version, sum });
    }
  }
  if (!go) throw new Error("the build information names no Go version");
  if (modules.length === 0) throw new Error("the build information names no module");
  return { go, modules };
}

/** A module path or version as the Go module proxy's URLs write it: each capital letter as ! and its lower case. */
export const escapePath = (p) => p.replace(/[A-Z]/g, (c) => `!${c.toLowerCase()}`);

const byBytes = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b));

/** Go's h1 of a module's archive: the SHA-256 of "<sha256 hex>  <name>\n" for each file, sorted by name, in base64. */
export function hash1(archive) {
  const zip = readZip(archive);
  const names = zip.names.filter((n) => !n.endsWith("/")).sort(byBytes);
  const lines = names.map((n) => {
    if (n.includes(NL)) throw new Error(`the archive holds a name with a newline: ${JSON.stringify(n)}`);
    return `${createHash("sha256").update(zip.read(n)).digest("hex")}  ${n}${NL}`;
  });
  return `h1:${createHash("sha256").update(lines.join("")).digest("base64")}`;
}

/**
 * The licence and notice files at a module's root, from its archive, once the archive hashes to the
 * h1 the binary records; an archive with a file outside the module's directory, or with no such
 * file at its root, is refused.
 */
export function moduleFiles(archive, { path, version, sum }) {
  const id = `${path}@${version}`;
  const actual = hash1(archive);
  if (actual !== sum) throw new Error(`${id}'s archive hashes to ${actual}, not the binary's ${sum}`);
  const prefix = `${id}/`;
  const zip = readZip(archive);
  const outside = zip.names.find((n) => !n.startsWith(prefix));
  if (outside !== undefined) throw new Error(`${id}'s archive holds ${outside}, outside ${prefix}`);
  const files = zip.names
    .filter((n) => !n.endsWith("/") && !n.slice(prefix.length).includes("/") && MODULE_NOTICE_FILES.test(n.slice(prefix.length)))
    .sort(byBytes)
    .map((n) => ({ name: n.slice(prefix.length), bytes: zip.read(n) }));
  if (files.length === 0) throw new Error(`${id} has no licence or notice file at its root`);
  return files;
}

/**
 * The base image the proxy's Dockerfile builds on, by reference and digest: its last stage's
 * FROM, or, for a last stage FROM scratch, the FROM of the stage whose root filesystem it copies
 * (SPEC-023 Amendment 2026-12-05).
 */
export function baseImage(dockerfile) {
  const stages = [];
  for (const line of readFileSync(dockerfile, "utf8").split(/\r?\n/)) {
    if (/^\s*FROM\s/i.test(line)) {
      const words = line.trim().split(/\s+/).slice(1).filter((w) => !w.startsWith("--"));
      const as = words.findIndex((w) => w.toLowerCase() === "as");
      stages.push({ from: words[0], name: as === -1 ? null : words[as + 1], lines: [] });
    } else if (stages.length > 0) {
      stages.at(-1).lines.push(line);
    }
  }
  const last = stages.at(-1);
  if (last.from !== "scratch") return last.from;
  const copied = last.lines.map((l) => /^\s*COPY\s+--from=(\S+)\s+\/\s+\/\s*$/i.exec(l)?.[1]).find(Boolean);
  const root = stages.find((s) => s.name === copied);
  if (!root) throw new Error(`${dockerfile}: its last stage FROM scratch copies no stage's root`);
  return root.from;
}

/** The module directory a committed module's files are under. */
const moduleDir = (dir, m) => join(dir, "modules", ...`${escapePath(m.path)}@${escapePath(m.version)}`.split("/"));

/**
 * The committed files: modules.txt's Go version and modules, each module's files, Go's standard
 * library's LICENSE, and the base image the Dockerfile beside them names. Each text is read as
 * UTF-8 with LF line endings.
 */
export function readCommitted(dir) {
  const list = readFileSync(join(dir, "modules.txt"), "utf8");
  const { go, modules } = parseBuildInfo(list.split(/\r?\n/).filter((l) => !l.startsWith("toolchain\t")).join(NL));
  return {
    go,
    base: baseImage(join(dir, "..", "Dockerfile")),
    modules: modules.map((m) => {
      const at = moduleDir(dir, m);
      const names = readdirSync(at).sort(byBytes);
      return { ...m, files: names.map((name) => ({ name, text: normalizedText(readFileSync(join(at, name)), `${m.path}@${m.version}'s ${name}`) })) };
    }),
    stdlib: normalizedText(readFileSync(join(dir, "go", "LICENSE")), "Go's LICENSE"),
  };
}

/**
 * The proxy's THIRD-PARTY-NOTICES: SPEC-023's first Amendment 2026-10-26, item 2's lines (the base
 * image, no package added), then each module, sorted by path and version, with its files, and Go's
 * standard library; each text given once, as [Tn], where it is first carried.
 */
export function renderProxyNotices({ base, go, modules, stdlib }) {
  const ids = new Map();
  const ref = (text) => {
    const body = text.replace(/\n+$/, "");
    if (!ids.has(body)) ids.set(body, `T${ids.size + 1}`);
    return ids.get(body);
  };
  const sorted = [...modules].sort((a, b) => byBytes(a.path, b.path) || byBytes(a.version, b.version));
  const out = [
    "Third-party notices: CyberGuard proxy",
    "",
    "This image carries CyberGuard's Caddyfile, under the licence in LICENSE beside this file,",
    "and the third-party software named below.",
    "",
    `Base image: ${base}`,
    "The base image's software is Caddy, built from the Go modules this file names with the texts",
    "of their licence and notice files, and the Alpine Linux packages, distributed as their",
    "publishers distribute them, with the licence information they carry.",
    "",
    "The image adds no third-party package to its base image.",
    "",
    `Caddy's binary, /usr/bin/caddy, is built with ${go} from these ${sorted.length} modules, as its build`,
    "information records them, each with the licence and notice files at its root; a text carried",
    "by more than one is given once, as [Tn]:",
    "",
    // SPEC-029 §3, MPL's scope: a module under MPL names its own published source, its archive.
    ...sorted.map(
      (m) =>
        `${m.path} ${m.version}: ${m.files.map((f) => `${f.name} [${ref(f.text)}]`).join(", ")}${
          m.files.some((f) => /Mozilla Public License/i.test(f.text))
            ? `; its source: ${GOPROXY}/${escapePath(m.path)}/@v/${escapePath(m.version)}.zip`
            : ""
        }`,
    ),
    `Go's standard library, ${go}: LICENSE [${ref(stdlib)}]`,
  ];
  for (const [body, id] of ids) out.push("", `---------- [${id}] ----------`, body);
  return `${out.join(NL)}${NL}`;
}

async function download(url) {
  const r = await fetch(url);
  if (!r.ok) throw new Error(`${url}: HTTP ${r.status}`);
  return Buffer.from(await r.arrayBuffer());
}

/**
 * Go's standard library's LICENSE for a Go version: the LICENSE of the toolchain module of that
 * version for linux/amd64, its archive checked against the checksum database's h1.
 */
async function stdlibLicence(go) {
  const version = `v0.0.1-${go}.linux-amd64`;
  const lookup = (await download(`${GOSUMDB}/lookup/golang.org/toolchain@${version}`)).toString("utf8");
  const sum = lookup.split(NL).find((l) => l.startsWith(`golang.org/toolchain ${version} h1:`))?.split(" ")[2];
  if (!sum) throw new Error(`the checksum database names no h1 for golang.org/toolchain@${version}`);
  const archive = await download(`${GOPROXY}/golang.org/toolchain/@v/${version}.zip`);
  const files = moduleFiles(archive, { path: "golang.org/toolchain", version, sum });
  const licence = files.find((f) => f.name === "LICENSE");
  if (!licence) throw new Error(`golang.org/toolchain@${version} has no LICENSE at its root`);
  return { version, sum, bytes: licence.bytes };
}

/** The fetch: every module's files and Go's LICENSE written under `dir`, which is replaced whole. */
async function fetchAll(buildInfo, dir) {
  const { go, modules } = parseBuildInfo(buildInfo);
  const fetched = [];
  for (const m of modules) {
    const archive = await download(`${GOPROXY}/${escapePath(m.path)}/@v/${escapePath(m.version)}.zip`);
    fetched.push({ m, files: moduleFiles(archive, m) });
    process.stdout.write(`${m.path}@${m.version}: ${fetched.at(-1).files.map((f) => f.name).join(", ")}\n`);
  }
  const stdlib = await stdlibLicence(go);
  rmSync(join(dir, "modules"), { recursive: true, force: true });
  rmSync(join(dir, "go"), { recursive: true, force: true });
  // Each text written as UTF-8 with LF line endings, as the repository keeps text (.gitattributes)
  // and as the render reads it; a text that is not UTF-8 is refused.
  for (const { m, files } of fetched) {
    const at = moduleDir(dir, m);
    mkdirSync(at, { recursive: true });
    for (const f of files) writeFileSync(join(at, f.name), normalizedText(f.bytes, `${m.path}@${m.version}'s ${f.name}`));
  }
  mkdirSync(join(dir, "go"), { recursive: true });
  writeFileSync(join(dir, "go", "LICENSE"), normalizedText(stdlib.bytes, "Go's LICENSE"));
  const list = [`go\t${go}`, `toolchain\tgolang.org/toolchain\t${stdlib.version}\t${stdlib.sum}`, ...modules.map((m) => `dep\t${m.path}\t${m.version}\t${m.sum}`)];
  writeFileSync(join(dir, "modules.txt"), `${list.join(NL)}${NL}`);
  return { go, modules: modules.length };
}

function arg(name) {
  const i = process.argv.indexOf(name);
  return i === -1 ? undefined : process.argv[i + 1];
}

// Run as a command, by whatever path: the loader resolves links in its own URL.
if (process.argv[1] && fileURLToPath(import.meta.url) === realpathSync(resolve(process.argv[1]))) {
  const command = process.argv[2];
  const usage = "usage: proxy-notices.mjs fetch --build-info <file> [--out <dir>] | render [--out <file>]\n";
  try {
    if (command === "fetch" && arg("--build-info")) {
      const r = await fetchAll(readFileSync(resolve(arg("--build-info")), "utf8"), resolve(arg("--out") ?? join(PROXY, "notices")));
      process.stdout.write(`proxy notices: ${r.modules} modules and Go ${r.go}'s licence fetched and checked\n`);
    } else if (command === "render") {
      const out = resolve(arg("--out") ?? join(PROXY, "THIRD-PARTY-NOTICES"));
      writeFileSync(out, renderProxyNotices(readCommitted(join(PROXY, "notices"))));
      process.stdout.write(`proxy notices: ${out}\n`);
    } else {
      process.stderr.write(usage);
      process.exit(2);
    }
  } catch (e) {
    process.stderr.write(`proxy notices refused: ${e instanceof Error ? e.message : String(e)}\n`);
    process.exit(1);
  }
}
