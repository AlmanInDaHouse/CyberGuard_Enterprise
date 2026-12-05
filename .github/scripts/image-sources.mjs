#!/usr/bin/env node
// SPEC-029 §Data contracts §4 and its Amendment 2026-12-05 (debt #130): the release's asset
// cyberguard-image-sources-X.Y.Z.tar, the source of each operating-system package the four images
// hold under GPL, LGPL or MPL, alone or among other licences, once for each origin; and the check
// of a built image against it.
//
//   node .github/scripts/image-sources.mjs make --version <v> --out <dir>
//   node .github/scripts/image-sources.mjs check --asset <tar> (--layout <oci dir> | --image <ref>)
//
// make builds each Dockerfile's pruned root (its `root` stage, the base image less the packages
// it removes) before any image is built, and reads its package database and Alpine release. For
// each package that asks for its source it finds, on the image's Alpine branch of Alpine's
// aports repository, the commit that brought the package's version and release (the oldest of the
// newest run of commits whose APKBUILD gives them), takes the origin's directory at that commit,
// and fetches each upstream file the APKBUILD names, from the URL it names or else from Alpine's
// distfiles mirror; every file, local or fetched, is checked against the APKBUILD's sha512sums
// entry. The APKBUILD is read by the pinned base image's shell, in a container with no network,
// no capability and a read-only filesystem. It writes <out>/cyberguard-image-sources-<v>.tar,
// whose SOURCES file names each origin, its commit, the packages that need it and each file's
// SHA-512. It fails, writing no asset, when a source cannot be found, fetched or verified.
//
// check reads an image's package database and Alpine release, from an OCI layout or from an
// image the daemon pulls, and fails, naming each, on a package that asks for its source and whose
// origin, at its version, the asset does not hold.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { gunzipSync } from "node:zlib";
import { asksForSource, imageSourcesAsset, parseInstalled } from "./os-packages.mjs";
import { IMAGES } from "./release-images.mjs";

const REPO = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const NL = String.fromCharCode(10);

export const GITLAB = "https://gitlab.alpinelinux.org/api/v4/projects/alpine%2Faports";
export const DISTFILES = "https://distfiles.alpinelinux.org/distfiles";
/** The aports repositories an origin is looked for in, in order. */
const REPOSITORIES = ["main", "community"];
/** The variables abuild sets before it reads an APKBUILD, for linux/amd64. */
const BUILD_ENV = {
  CARCH: "x86_64",
  CTARGET_ARCH: "x86_64",
  CBUILD: "x86_64-alpine-linux-musl",
  CHOST: "x86_64-alpine-linux-musl",
  CTARGET: "x86_64-alpine-linux-musl",
};

const sha512 = (bytes) => createHash("sha512").update(bytes).digest("hex");
const byBytes = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

// --- tar -------------------------------------------------------------------------------------

function paxRecords(body) {
  const out = {};
  for (let at = 0; at < body.length; ) {
    const space = body.indexOf(0x20, at);
    if (space === -1) break;
    const length = Number(body.subarray(at, space).toString("latin1"));
    if (!Number.isInteger(length) || length <= 0) break;
    const record = body.subarray(space + 1, at + length - 1).toString("utf8");
    const eq = record.indexOf("=");
    if (eq > 0) out[record.slice(0, eq)] = record.slice(eq + 1);
    at += length;
  }
  return out;
}

/** A tar archive's entries, gzip-compressed or not: { name, type, data, link }. */
export function readTar(archive) {
  const buf = archive[0] === 0x1f && archive[1] === 0x8b ? gunzipSync(archive) : archive;
  const out = [];
  let pax = {};
  let longName = null;
  for (let at = 0; at + 512 <= buf.length; ) {
    const header = buf.subarray(at, at + 512);
    if (header.every((b) => b === 0)) break;
    const text = (from, length) => {
      const field = header.subarray(from, from + length);
      const end = field.indexOf(0);
      return field.subarray(0, end === -1 ? length : end).toString("utf8");
    };
    const size = header[124] & 0x80 ? Number(header.readBigUInt64BE(128)) : Number.parseInt(text(124, 12).trim() || "0", 8);
    const type = header[156] === 0 ? "0" : String.fromCharCode(header[156]);
    const data = buf.subarray(at + 512, at + 512 + size);
    at += 512 + Math.ceil(size / 512) * 512;
    if (type === "x") {
      pax = paxRecords(data);
      continue;
    }
    if (type === "L") {
      const end = data.indexOf(0);
      longName = data.subarray(0, end === -1 ? data.length : end).toString("utf8");
      continue;
    }
    if (type === "g" || type === "K") continue;
    const prefix = text(345, 155);
    const name = pax.path ?? longName ?? (prefix ? `${prefix}/${text(0, 100)}` : text(0, 100));
    out.push({ name: name.replace(/^\.\//, "").replace(/\/$/, ""), type, data, link: pax.linkpath ?? text(157, 100) });
    pax = {};
    longName = null;
  }
  return out;
}

/** A ustar header field: an octal number filling `length` bytes but the last, a NUL. */
const octal = (n, length) => `${n.toString(8).padStart(length - 1, "0")}${String.fromCharCode(0)}`;

const pad = (data) => Buffer.concat([data, Buffer.alloc((512 - (data.length % 512)) % 512)]);

/** One ustar header, owned by 0 and dated 0. */
function ustarHeader(name, size, type, mode, link = "") {
  const header = Buffer.alloc(512);
  header.write(name, 0, 100, "utf8");
  header.write(link, 157, 100, "utf8");
  header.write(octal(mode, 8), 100, 8, "latin1");
  header.write(octal(0, 8), 108, 8, "latin1");
  header.write(octal(0, 8), 116, 8, "latin1");
  header.write(octal(size, 12), 124, 12, "latin1");
  header.write(octal(0, 12), 136, 12, "latin1");
  header.fill(0x20, 148, 156);
  header.write(type, 156, 1, "latin1");
  header.write("ustar", 257, 5, "latin1");
  header.write("00", 263, 2, "latin1");
  let sum = 0;
  for (const b of header) sum += b;
  header.write(octal(sum, 7), 148, 7, "latin1");
  return header;
}

/** A pax record, `<length> <key>=<value>` and a newline, its length counting itself. */
function paxRecord(key, value) {
  const body = ` ${key}=${value}${NL}`;
  const size = Buffer.byteLength(body);
  let length = size + 1;
  while (String(length).length + size !== length) length = String(length).length + size;
  return `${length}${body}`;
}

/** One entry's headers: a pax header first when its path or link does not fit ustar's fields. */
function entryHeaders(name, size, type, mode, link = "") {
  if (Buffer.byteLength(name) <= 100 && Buffer.byteLength(link) <= 100) return [ustarHeader(name, size, type, mode, link)];
  const pax = Buffer.from(`${paxRecord("path", name)}${link ? paxRecord("linkpath", link) : ""}`);
  return [ustarHeader("PaxHeader", pax.length, "x", 0o644), pad(pax), ustarHeader(name.slice(0, 100), size, type, mode, link.slice(0, 100))];
}

/**
 * A deterministic tar: the files given, as { name: bytes or { link } }, sorted, their
 * directories made, each owned by 0 and dated 0.
 */
export function writeTar(files) {
  const names = Object.keys(files).sort(byBytes);
  const dirs = new Set();
  for (const name of names) {
    const parts = name.split("/");
    for (let i = 1; i < parts.length; i++) dirs.add(`${parts.slice(0, i).join("/")}/`);
  }
  const all = [...dirs, ...names].sort(byBytes);
  const chunks = [];
  for (const name of all) {
    if (name.endsWith("/")) {
      chunks.push(...entryHeaders(name, 0, "5", 0o755));
    } else if (Buffer.isBuffer(files[name])) {
      chunks.push(...entryHeaders(name, files[name].length, "0", 0o644), pad(files[name]));
    } else {
      chunks.push(...entryHeaders(name, 0, "2", 0o777, files[name].link));
    }
  }
  chunks.push(Buffer.alloc(1024));
  return Buffer.concat(chunks);
}

// --- what the images hold -----------------------------------------------------------------------

/** The Alpine branch of a release: `3.24-stable` for `3.24.3`. */
export function alpineBranch(release) {
  const m = /^(\d+)\.(\d+)\.\d+/.exec(release.trim());
  if (!m) throw new Error(`not an Alpine release: ${release.trim()}`);
  return `${m[1]}.${m[2]}-stable`;
}

/** The package database and Alpine release among a root filesystem's tar entries, the last of each name winning, a whiteout removing. */
export function rootFacts(entries) {
  const files = new Map();
  for (const e of entries) {
    const base = e.name.slice(e.name.lastIndexOf("/") + 1);
    if (base.startsWith(".wh.")) {
      files.delete(`${e.name.slice(0, e.name.length - base.length)}${base.slice(4)}`);
      continue;
    }
    if (e.name === "lib/apk/db/installed" || e.name === "etc/alpine-release") files.set(e.name, e.data);
  }
  const installed = files.get("lib/apk/db/installed");
  const release = files.get("etc/alpine-release");
  if (!installed || !release) throw new Error("no lib/apk/db/installed or etc/alpine-release");
  return { packages: parseInstalled(installed.toString("utf8")), branch: alpineBranch(release.toString("utf8")) };
}

/** The packages of the given facts that ask for their source, by `<branch> <origin> <version>`. */
export function neededSources(byImage) {
  const needed = new Map();
  for (const [image, { packages, branch }] of Object.entries(byImage)) {
    for (const p of packages.filter((x) => asksForSource(x.licence))) {
      const key = `${branch} ${p.origin} ${p.version}`;
      if (!needed.has(key)) needed.set(key, { branch, origin: p.origin, version: p.version, packages: [] });
      needed.get(key).packages.push(`${image}: ${p.name} (${p.licence})`);
    }
  }
  return [...needed.values()].sort((a, b) => byBytes(`${a.branch} ${a.origin}`, `${b.branch} ${b.origin}`));
}

// --- Alpine's aports ------------------------------------------------------------------------------

/**
 * A URL's body, following up to five redirects, within ten minutes. Node's https client: GitLab
 * answers Node's fetch with 406 Not Acceptable.
 */
function download(url, redirects = 5) {
  return new Promise((done, fail) => {
    const client = url.startsWith("https:") ? https : http;
    const req = client.get(url, { headers: { "user-agent": "cyberguard-release" } }, (res) => {
      if ([301, 302, 303, 307, 308].includes(res.statusCode) && res.headers.location && redirects > 0) {
        res.resume();
        download(new URL(res.headers.location, url).href, redirects - 1).then(done, fail);
        return;
      }
      if (res.statusCode !== 200) {
        res.resume();
        fail(Object.assign(new Error(`${url}: HTTP ${res.statusCode}`), { status: res.statusCode }));
        return;
      }
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => done(Buffer.concat(chunks)));
      res.on("error", fail);
    });
    req.setTimeout(600_000, () => req.destroy(new Error(`${url}: timed out`)));
    req.on("error", fail);
  });
}

/** A URL's body, tried three times but on a 404. */
async function fetchOk(url, tries = 3) {
  let last;
  for (let i = 0; i < tries; i++) {
    try {
      return await download(url);
    } catch (e) {
      last = e;
      if (e.status === 404) break;
    }
    await new Promise((done) => setTimeout(done, 2000 * (i + 1)));
  }
  throw last;
}

/** An APKBUILD's literal pkgver and pkgrel; null when either is not a literal. */
export function apkbuildVersion(text) {
  const ver = /^pkgver=([0-9A-Za-z._+~-]+)$/m.exec(text)?.[1];
  const rel = /^pkgrel=(\d+)$/m.exec(text)?.[1];
  return ver && rel ? `${ver}-r${rel}` : null;
}

/**
 * The commit of `branch` that brought `origin` at `version`: the oldest of the newest run of
 * commits touching its APKBUILD whose APKBUILD gives that version and release.
 */
export async function findCommit({ branch, origin, version }, get = fetchOk) {
  for (const repository of REPOSITORIES) {
    const path = `${repository}/${origin}/APKBUILD`;
    let found = null;
    for (let page = 1; page <= 30; page++) {
      const list = JSON.parse((await get(`${GITLAB}/repository/commits?ref_name=${encodeURIComponent(branch)}&path=${encodeURIComponent(path)}&per_page=100&page=${page}`)).toString("utf8"));
      if (list.length === 0) break;
      for (const c of list) {
        const text = (await get(`${GITLAB}/repository/files/${encodeURIComponent(path)}/raw?ref=${c.id}`)).toString("utf8");
        const at = apkbuildVersion(text);
        if (at === version) found = { repository, commit: c.id };
        else if (found) return found;
      }
    }
    if (found) return found;
  }
  throw new Error(`${branch}: no commit of aports gives ${origin} ${version}`);
}

/** An origin's directory at a commit: { name: bytes }, names relative to it. */
export async function originFiles({ repository, origin, commit }, get = fetchOk) {
  const entries = readTar(await get(`${GITLAB}/repository/archive.tar.gz?sha=${commit}&path=${encodeURIComponent(`${repository}/${origin}`)}`));
  const files = {};
  for (const e of entries) {
    const at = e.name.indexOf(`/${repository}/${origin}/`);
    if (at === -1) continue;
    const name = e.name.slice(at + repository.length + origin.length + 3);
    if (e.type === "0") files[name] = e.data;
    else if (e.type === "2") files[name] = { link: e.link };
    else if (e.type !== "5") throw new Error(`${repository}/${origin}/${name} at ${commit}: not a file, a link or a directory`);
  }
  if (!Buffer.isBuffer(files.APKBUILD)) throw new Error(`${repository}/${origin} at ${commit} has no APKBUILD`);
  return files;
}

/** A file of an origin's directory, a link within it followed. */
function dirFile(dir, name, depth = 0) {
  const f = dir[name];
  if (f === undefined || depth > 8) return undefined;
  if (Buffer.isBuffer(f)) return f;
  const target = [...name.split("/").slice(0, -1), ...f.link.split("/")].filter((p) => p && p !== ".").join("/");
  return dirFile(dir, target, depth + 1);
}

/**
 * An APKBUILD's source and sha512sums, as abuild reads them: the file read by the pinned base
 * image's shell, with abuild's build variables, in a container with no network.
 */
export function apkbuildSources(apkbuild, sandboxImage) {
  const dir = mkdtempSync(join(tmpdir(), "cg-apkbuild-"));
  try {
    // Readable by the container's user, 65534: mkdtemp makes the directory 0700.
    chmodSync(dir, 0o755);
    writeFileSync(join(dir, "APKBUILD"), apkbuild, { mode: 0o644 });
    chmodSync(join(dir, "APKBUILD"), 0o644);
    const env = Object.entries(BUILD_ENV).flatMap(([k, v]) => ["-e", `${k}=${v}`]);
    let out;
    try {
      out = execFileSync(
        "docker",
        [
          "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
          "--user", "65534:65534", "-v", `${dir}:/aports:ro`, ...env, "--entrypoint", "/bin/sh", sandboxImage, "-c",
          'cd /aports || exit 3; . ./APKBUILD > /dev/null 2>&1; set -f; printf "%s\\n" "@source" $source "@sha512sums" "$sha512sums"',
        ],
        { encoding: "utf8", maxBuffer: 16 * 1024 * 1024, stdio: ["ignore", "pipe", "pipe"] },
      );
    } catch (e) {
      throw new Error(`the APKBUILD could not be read: ${String(e.stderr ?? e.message).trim().split(NL)[0]}`);
    }
    const lines = out.split(NL);
    const at = lines.indexOf("@sha512sums");
    if (lines[0] !== "@source" || at === -1) throw new Error("the APKBUILD could not be read");
    const sources = lines.slice(1, at).filter(Boolean);
    const sums = new Map();
    for (const line of lines.slice(at + 1)) {
      const m = /^([0-9a-f]{128})\s+(\S+)$/.exec(line.trim());
      if (m) sums.set(m[2], m[1]);
    }
    return { sources, sums };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** A source entry's file name and URL (none for a file of the directory). */
export function sourceEntry(entry) {
  const split = entry.indexOf("::");
  const url = split === -1 ? (entry.includes("://") ? entry : null) : entry.slice(split + 2);
  const name = split === -1 ? (url ? basename(new URL(url).pathname) : entry) : entry.slice(0, split);
  return { name, url };
}

/** The pinned base image the Node images' roots are built from, the sandbox's image. */
export function sandboxImage() {
  const from = /^FROM\s+(\S+)\s+AS\s+root\s*$/im.exec(readFileSync(join(REPO, "services", "api", "Dockerfile"), "utf8"))?.[1];
  if (!from || !/@sha256:[0-9a-f]{64}$/.test(from)) throw new Error("services/api/Dockerfile names no pinned root stage");
  return from;
}

/** One origin's files for the asset, each verified: { files: { path: bytes }, record }. */
export async function originSource(need, { get = fetchOk, readApkbuild = (text) => apkbuildSources(text, sandboxImage()) } = {}) {
  const { repository, commit } = await findCommit(need, get);
  const dir = await originFiles({ repository, origin: need.origin, commit }, get);
  const { sources, sums } = readApkbuild(dir.APKBUILD);
  const root = `${need.branch}/${need.origin}-${need.version}`;
  // A read that gave no source, or one that left out an entry sha512sums names, fails: the
  // asset would lack a source the APKBUILD names.
  if (sources.length === 0) throw new Error(`${root}: its APKBUILD names no source`);
  const named = new Set(sources.map((s) => sourceEntry(s).name));
  const unclaimed = [...sums.keys()].filter((n) => !named.has(n));
  if (unclaimed.length > 0) throw new Error(`${root}: its sha512sums names ${unclaimed.join(", ")}, which no source entry names`);
  const files = {};
  const lines = [];
  for (const [name, bytes] of Object.entries(dir).sort(([a], [b]) => byBytes(a, b))) {
    files[`${root}/aports/${repository}/${need.origin}/${name}`] = bytes;
  }
  const minor = need.branch.replace(/-stable$/, "");
  for (const entry of sources) {
    const { name, url } = sourceEntry(entry);
    const sum = sums.get(name);
    if (!sum) throw new Error(`${root}: ${name} has no sha512sums entry`);
    let bytes;
    if (!url) {
      bytes = dirFile(dir, name);
      if (!bytes) throw new Error(`${root}: ${name} is not in the directory`);
    } else {
      for (const from of [url, `${DISTFILES}/v${minor}/${name}`]) {
        try {
          const got = await get(from);
          if (sha512(got) === sum) {
            bytes = got;
            break;
          }
        } catch {
          // the next mirror
        }
      }
      if (!bytes) throw new Error(`${root}: ${name} could not be fetched with its sha512sums entry from ${url} or Alpine's distfiles`);
      files[`${root}/distfiles/${name}`] = bytes;
    }
    if (sha512(bytes) !== sum) throw new Error(`${root}: ${name} does not match its sha512sums entry`);
    lines.push(`  sha512 ${sum} ${url ? `distfiles/${name} (${url})` : `aports/${repository}/${need.origin}/${name}`}`);
  }
  const record = [
    `${need.branch} ${need.origin} ${need.version}`,
    `  aports: ${repository}/${need.origin} at ${commit}`,
    ...need.packages.map((p) => `  package ${p}`),
    ...lines,
  ].join(NL);
  return { files, record };
}

/** The asset's bytes: the SOURCES file and each origin's files, under one directory. */
export function assetTar(version, origins) {
  const top = imageSourcesAsset(version).replace(/\.tar$/, "");
  const files = {};
  const sources = [
    `The source of the operating-system packages CyberGuard ${version}'s images hold under GPL, LGPL`,
    "or MPL, alone or among other licences (SPEC-029 §Data contracts §4): for each origin at its",
    "version, its directory of Alpine's aports repository at the commit of its Alpine branch that",
    "brought that version (aports/), and the upstream files its APKBUILD names (distfiles/), each",
    "checked against the APKBUILD's sha512sums entry. Each origin is named below with its commit, the",
    "packages of each image that need it, and each file's SHA-512.",
    "",
    ...origins.map((o) => `${o.record}${NL}`),
  ];
  files[`${top}/SOURCES`] = Buffer.from(`${sources.join(NL)}`);
  for (const o of origins) for (const [path, bytes] of Object.entries(o.files)) files[`${top}/${path}`] = bytes;
  return writeTar(files);
}

/** The origins an asset holds, as `<branch>/<origin>-<version>`. */
export function assetOrigins(asset) {
  const held = new Set();
  for (const e of readTar(asset)) {
    const parts = e.name.split("/");
    if (parts.length >= 4 && parts[3] === "aports") held.add(`${parts[1]}/${parts[2]}`);
  }
  return held;
}

/** The packages of an image's facts that ask for their source and whose origin the asset does not hold. */
export function missingFrom(held, { packages, branch }) {
  return packages
    .filter((p) => asksForSource(p.licence) && !held.has(`${branch}/${p.origin}-${p.version}`))
    .map((p) => `${p.name} ${p.version} (origin ${p.origin}, ${p.licence})`);
}

// --- images --------------------------------------------------------------------------------------

/** An OCI layout's linux/amd64 image's root filesystem entries, its layers in order. */
export function layoutEntries(layout) {
  const blob = (digest) => readFileSync(join(layout, "blobs", ...digest.split(":")));
  const json = (digest) => JSON.parse(blob(digest).toString("utf8"));
  let manifest = JSON.parse(readFileSync(join(layout, "index.json"), "utf8")).manifests[0];
  for (let depth = 0; depth < 4 && /index|manifest\.list/.test(manifest.mediaType ?? ""); depth++) {
    const index = json(manifest.digest);
    manifest = index.manifests.find((m) => m.platform?.os === "linux" && m.platform?.architecture === "amd64") ?? index.manifests[0];
  }
  return json(manifest.digest).layers.flatMap((l) => readTar(blob(l.digest)));
}

/**
 * An image's package database and Alpine release, copied out of a container never started; the
 * image pulled first unless `pull` is false (an image the daemon already holds).
 */
export function imageEntries(ref, { pull = true } = {}) {
  if (pull) execFileSync("docker", ["pull", "--platform", "linux/amd64", ref], { stdio: ["ignore", "ignore", "inherit"] });
  const id = execFileSync("docker", ["create", "--platform", "linux/amd64", ref], { encoding: "utf8" }).trim();
  try {
    return ["/lib/apk/db/installed", "/etc/alpine-release"].flatMap((p) =>
      readTar(execFileSync("docker", ["cp", `${id}:${p}`, "-"], { maxBuffer: 64 * 1024 * 1024 })).map((e) => ({ ...e, name: p.slice(1) })),
    );
  } finally {
    execFileSync("docker", ["rm", id], { stdio: "ignore" });
  }
}

/** The check of one image against the asset: throws, naming each package, when one is outside it. */
export function checkImage(asset, entries, what) {
  const missing = missingFrom(assetOrigins(asset), rootFacts(entries));
  if (missing.length > 0) throw new Error(`${what}: the image-sources asset holds no source for ${missing.join("; ")}`);
}

function arg(name) {
  const i = process.argv.indexOf(name);
  if (i === -1) return undefined;
  const v = process.argv[i + 1];
  if (v === undefined || v.startsWith("--")) throw new Error(`${name} needs a value`);
  return v;
}

/** Each image's pruned root, built from its Dockerfile's root stage for linux/amd64. */
function buildRoots(work) {
  const byImage = {};
  for (const { name, dockerfile } of IMAGES) {
    const tar = join(work, `${name}-root.tar`);
    execFileSync("docker", ["build", "--platform", "linux/amd64", "--target", "root", "--output", `type=tar,dest=${tar}`, "--file", dockerfile, "."], {
      cwd: REPO,
      stdio: ["ignore", "inherit", "inherit"],
    });
    byImage[name] = rootFacts(readTar(readFileSync(tar)));
    rmSync(tar, { force: true });
  }
  return byImage;
}

// Run as a command, by whatever path: the loader resolves links in its own URL.
if (process.argv[1] && fileURLToPath(import.meta.url) === realpathSync(resolve(process.argv[1]))) {
  try {
    const command = process.argv[2];
    if (command === "make") {
      const version = arg("--version");
      const out = arg("--out");
      if (!version || !out) throw new Error("make: --version and --out are required");
      const work = mkdtempSync(join(tmpdir(), "cg-image-sources-"));
      try {
        const needs = neededSources(buildRoots(work));
        const origins = [];
        for (const need of needs) {
          origins.push(await originSource(need));
          process.stdout.write(`image sources: ${need.branch} ${need.origin} ${need.version}${NL}`);
        }
        mkdirSync(out, { recursive: true });
        const file = join(out, imageSourcesAsset(version));
        writeFileSync(file, assetTar(version, origins));
        process.stdout.write(`${file}${NL}`);
      } finally {
        rmSync(work, { recursive: true, force: true });
      }
    } else if (command === "check") {
      const asset = arg("--asset");
      const layout = arg("--layout");
      const image = arg("--image");
      if (!asset || (!layout) === (!image)) throw new Error("check: --asset and one of --layout or --image are required");
      checkImage(readFileSync(asset), layout ? layoutEntries(layout) : imageEntries(image), layout ?? image);
      process.stdout.write(`image sources: ${layout ?? image} holds no package outside the asset${NL}`);
    } else {
      process.stderr.write(`usage: image-sources.mjs make --version <v> --out <dir> | check --asset <tar> (--layout <dir> | --image <ref>)${NL}`);
      process.exit(2);
    }
  } catch (e) {
    process.stderr.write(`image sources: ${e instanceof Error ? e.message : String(e)}${NL}`);
    process.exit(1);
  }
}
