// SPEC-029 §Data contracts §4 and its Amendment 2026-12-05 (debt #130): the image-sources asset,
// .github/scripts/image-sources.mjs, over values made for it: its tar, the Alpine branch, the
// packages that ask for their source, the commit of aports that brought a version, an origin's
// directory and its upstream files checked against the APKBUILD's sha512sums, the asset and the
// check of an image against it. That the APKBUILD is read in a container with no network is
// images.test.mjs's (it needs the Docker engine); that the release dry run's asset holds the
// source of every package of the four images' databases that asks for it is release.test.mjs's.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { gzipSync } from "node:zlib";
import {
  alpineBranch,
  apkbuildVersion,
  assetOrigins,
  assetTar,
  checkImage,
  DISTFILES,
  findCommit,
  GITLAB,
  layoutEntries,
  missingFrom,
  neededSources,
  originFiles,
  originSource,
  readTar,
  rootFacts,
  sourceEntry,
  writeTar,
} from "../../../.github/scripts/image-sources.mjs";
import { REPO, run } from "./lib.mjs";

const NL = String.fromCharCode(10);
const SCRIPT = join(REPO, ".github", "scripts", "image-sources.mjs");
const sha512 = (b) => createHash("sha512").update(b).digest("hex");
const root = mkdtempSync(join(tmpdir(), "cg-image-sources-"));
after(() => rmSync(root, { recursive: true, force: true }));

/** An apk installed database's text. */
const db = (...blocks) => `${blocks.map((b) => Object.entries(b).map(([k, v]) => `${k}:${v}`).join(NL)).join(`${NL}${NL}`)}${NL}${NL}`;
const BUSYBOX = { P: "busybox", V: "1.37.0-r31", o: "busybox", L: "GPL-2.0-only" };
const BINSH = { P: "busybox-binsh", V: "1.37.0-r31", o: "busybox", L: "GPL-2.0-only" };
const MUSL = { P: "musl", V: "1.2.6-r3", o: "musl", L: "MIT" };
const BUNDLE = { P: "ca-certificates-bundle", V: "20261020-r0", o: "ca-certificates", L: "MPL-2.0 AND MIT" };

test("a tar is written sorted, its directories made, long paths and links kept, and read back the same; the same files give the same bytes", () => {
  const long = `${"d".repeat(60)}/${"e".repeat(60)}/file.txt`;
  const files = { "b/one": Buffer.from("one"), "a.txt": Buffer.from("a"), [long]: Buffer.from("long"), "b/link": { link: "one" } };
  const tar = writeTar(files);
  assert.ok(tar.equals(writeTar({ ...files })), "the same bytes twice");
  const entries = readTar(tar);
  assert.deepEqual(
    entries.map((e) => `${e.type} ${e.name}`),
    ["0 a.txt", "5 b", "2 b/link", "0 b/one", `5 ${"d".repeat(60)}`, `5 ${"d".repeat(60)}/${"e".repeat(60)}`, `0 ${long}`],
  );
  assert.equal(entries.find((e) => e.name === long).data.toString(), "long");
  assert.equal(entries.find((e) => e.name === "b/link").link, "one");
  assert.ok(readTar(gzipSync(tar)).length === entries.length, "a gzip-compressed tar is read too");
});

test("the Alpine branch of a release; an image's packages and branch from its root, a later whiteout removing a file", () => {
  assert.equal(alpineBranch("3.24.3\n"), "3.24-stable");
  assert.throws(() => alpineBranch("edge"), /not an Alpine release/);
  const facts = rootFacts([
    { name: "etc/alpine-release", data: Buffer.from("3.23.7\n") },
    { name: "lib/apk/db/installed", data: Buffer.from(db(BUSYBOX)) },
    { name: "lib/apk/db/installed", data: Buffer.from(db(MUSL, BUSYBOX)) },
  ]);
  assert.equal(facts.branch, "3.23-stable");
  assert.deepEqual(facts.packages.map((p) => p.name), ["busybox", "musl"]);
  assert.throws(() => rootFacts([{ name: "etc/alpine-release", data: Buffer.from("3.24.3") }, { name: "lib/apk/db/installed", data: Buffer.from(db(MUSL)) }, { name: "lib/apk/db/.wh.installed", data: Buffer.alloc(0) }]), /no lib\/apk\/db\/installed/);
});

test("the sources needed: each package under GPL, LGPL or MPL, once per branch, origin and version, with the packages that need it", () => {
  const node = { branch: "3.24-stable", packages: rootFacts([{ name: "etc/alpine-release", data: Buffer.from("3.24.3") }, { name: "lib/apk/db/installed", data: Buffer.from(db(BUSYBOX, BINSH, MUSL, BUNDLE)) }]).packages };
  const needs = neededSources({ api: node, ingest: node, proxy: { branch: "3.23-stable", packages: node.packages } });
  assert.deepEqual(
    needs.map((n) => `${n.branch} ${n.origin} ${n.version}`),
    ["3.23-stable busybox 1.37.0-r31", "3.23-stable ca-certificates 20261020-r0", "3.24-stable busybox 1.37.0-r31", "3.24-stable ca-certificates 20261020-r0"],
  );
  assert.deepEqual(needs[2].packages, ["api: busybox (GPL-2.0-only)", "api: busybox-binsh (GPL-2.0-only)", "ingest: busybox (GPL-2.0-only)", "ingest: busybox-binsh (GPL-2.0-only)"]);
});

test("an APKBUILD's version and release; a source entry's file name and URL", () => {
  assert.equal(apkbuildVersion("pkgname=x\npkgver=1.37.0\npkgrel=31\n"), "1.37.0-r31");
  assert.equal(apkbuildVersion("pkgver=$_v\npkgrel=1\n"), null);
  assert.deepEqual(sourceEntry("https://busybox.net/downloads/busybox-1.37.0.tar.bz2"), { name: "busybox-1.37.0.tar.bz2", url: "https://busybox.net/downloads/busybox-1.37.0.tar.bz2" });
  assert.deepEqual(sourceEntry("protocols-6.4::https://salsa.debian.org/x/etc/protocols"), { name: "protocols-6.4", url: "https://salsa.debian.org/x/etc/protocols" });
  assert.deepEqual(sourceEntry("0001-fix.patch"), { name: "0001-fix.patch", url: null });
});

/** A fake of GitLab's API and of the mirrors: { url: bytes }, any other URL a 404. */
function server(routes) {
  const asked = [];
  const get = async (url) => {
    asked.push(url);
    if (!(url in routes)) throw Object.assign(new Error(`${url}: HTTP 404`), { status: 404 });
    const v = routes[url];
    if (v instanceof Error) throw v;
    return Buffer.isBuffer(v) ? v : Buffer.from(typeof v === "string" ? v : JSON.stringify(v));
  };
  return { get, asked };
}

const commits = (branch, path, page) => `${GITLAB}/repository/commits?ref_name=${encodeURIComponent(branch)}&path=${encodeURIComponent(path)}&per_page=100&page=${page}`;
const raw = (path, id) => `${GITLAB}/repository/files/${encodeURIComponent(path)}/raw?ref=${id}`;
const apkbuild = (rel) => `pkgname=busybox\npkgver=1.37.0\npkgrel=${rel}\n`;

test("the commit that brought a version: the oldest of the newest run of commits whose APKBUILD gives it; community when main has none; none found fails", async () => {
  const path = "main/busybox/APKBUILD";
  const { get } = server({
    [commits("3.24-stable", path, 1)]: [{ id: "c32" }, { id: "c31b" }, { id: "c31a" }],
    [commits("3.24-stable", path, 2)]: [{ id: "c30" }, { id: "c31old" }],
    [raw(path, "c32")]: apkbuild(32),
    [raw(path, "c31b")]: apkbuild(31),
    [raw(path, "c31a")]: apkbuild(31),
    [raw(path, "c30")]: apkbuild(30),
    [raw(path, "c31old")]: apkbuild(31),
  });
  assert.deepEqual(await findCommit({ branch: "3.24-stable", origin: "busybox", version: "1.37.0-r31" }, get), { repository: "main", commit: "c31a" });
  const community = "community/busybox/APKBUILD";
  const other = server({
    [commits("3.24-stable", path, 1)]: [],
    [commits("3.24-stable", community, 1)]: [{ id: "k1" }],
    [commits("3.24-stable", community, 2)]: [],
    [raw(community, "k1")]: apkbuild(31),
  });
  assert.deepEqual(await findCommit({ branch: "3.24-stable", origin: "busybox", version: "1.37.0-r31" }, other.get), { repository: "community", commit: "k1" });
  const none = server({ [commits("3.24-stable", path, 1)]: [], [commits("3.24-stable", community, 1)]: [] });
  await assert.rejects(findCommit({ branch: "3.24-stable", origin: "busybox", version: "1.37.0-r31" }, none.get), /3\.24-stable: no commit of aports gives busybox 1\.37\.0-r31/);
});

/** GitLab's archive of an aports directory at a commit: its files under a prefix. */
function archive(commit, dirPath, files) {
  const prefixed = {};
  for (const [name, v] of Object.entries(files)) prefixed[`aports-${commit}-${commit}-x/${dirPath}/${name}`] = v;
  return gzipSync(writeTar(prefixed));
}

const UPSTREAM = Buffer.from("the upstream tarball");
const PATCH = Buffer.from("a patch");
const BB = { branch: "3.24-stable", origin: "busybox", version: "1.37.0-r31", packages: ["api: busybox (GPL-2.0-only)"] };
const bbRoutes = (extra = {}) => ({
  [commits("3.24-stable", "main/busybox/APKBUILD", 1)]: [{ id: "c31" }, { id: "c30" }],
  [raw("main/busybox/APKBUILD", "c31")]: apkbuild(31),
  [raw("main/busybox/APKBUILD", "c30")]: apkbuild(30),
  [`${GITLAB}/repository/archive.tar.gz?sha=c31&path=${encodeURIComponent("main/busybox")}`]: archive("c31", "main/busybox", { APKBUILD: Buffer.from(apkbuild(31)), "0001-fix.patch": PATCH, "busybox.post-upgrade": { link: "busybox.pre-upgrade" }, "busybox.pre-upgrade": Buffer.from("script") }),
  ...extra,
});
const sources = (upstreamSum = sha512(UPSTREAM)) => () => ({
  sources: ["https://busybox.net/busybox-1.37.0.tar.bz2", "0001-fix.patch"],
  sums: new Map([["busybox-1.37.0.tar.bz2", upstreamSum], ["0001-fix.patch", sha512(PATCH)]]),
});

test("an origin's directory at its commit, links kept; its upstream files fetched from their URL or Alpine's distfiles, each checked against sha512sums", async () => {
  const dir = await originFiles({ repository: "main", origin: "busybox", commit: "c31" }, server(bbRoutes()).get);
  assert.deepEqual(Object.keys(dir).sort(), ["0001-fix.patch", "APKBUILD", "busybox.post-upgrade", "busybox.pre-upgrade"]);
  assert.deepEqual(dir["busybox.post-upgrade"], { link: "busybox.pre-upgrade" });
  // From the URL the APKBUILD names.
  const direct = await originSource(BB, { get: server(bbRoutes({ "https://busybox.net/busybox-1.37.0.tar.bz2": UPSTREAM })).get, readApkbuild: sources() });
  assert.ok(direct.files["3.24-stable/busybox-1.37.0-r31/distfiles/busybox-1.37.0.tar.bz2"].equals(UPSTREAM));
  assert.ok(direct.files["3.24-stable/busybox-1.37.0-r31/aports/main/busybox/0001-fix.patch"].equals(PATCH));
  assert.match(direct.record, /^3\.24-stable busybox 1\.37\.0-r31\n {2}aports: main\/busybox at c31\n {2}package api: busybox \(GPL-2\.0-only\)\n/);
  assert.ok(direct.record.includes(`  sha512 ${sha512(UPSTREAM)} distfiles/busybox-1.37.0.tar.bz2 (https://busybox.net/busybox-1.37.0.tar.bz2)`));
  assert.ok(direct.record.includes(`  sha512 ${sha512(PATCH)} aports/main/busybox/0001-fix.patch`));
  // The URL fails or serves other bytes: Alpine's distfiles, for the image's branch.
  for (const broken of [{}, { "https://busybox.net/busybox-1.37.0.tar.bz2": Buffer.from("tampered") }]) {
    const mirror = await originSource(BB, { get: server(bbRoutes({ ...broken, [`${DISTFILES}/v3.24/busybox-1.37.0.tar.bz2`]: UPSTREAM })).get, readApkbuild: sources() });
    assert.ok(mirror.files["3.24-stable/busybox-1.37.0-r31/distfiles/busybox-1.37.0.tar.bz2"].equals(UPSTREAM));
  }
});

test("an origin whose source cannot be fetched or does not verify fails, as does an entry with no sum or a local file that is not there", async () => {
  await assert.rejects(originSource(BB, { get: server(bbRoutes({ "https://busybox.net/busybox-1.37.0.tar.bz2": Buffer.from("tampered") })).get, readApkbuild: sources() }), /busybox-1\.37\.0\.tar\.bz2 could not be fetched with its sha512sums entry/);
  await assert.rejects(originSource(BB, { get: server(bbRoutes()).get, readApkbuild: () => ({ sources: ["0001-fix.patch"], sums: new Map() }) }), /0001-fix\.patch has no sha512sums entry/);
  // A read of the APKBUILD that gave no source, or left out an entry sha512sums names.
  await assert.rejects(originSource(BB, { get: server(bbRoutes()).get, readApkbuild: () => ({ sources: [], sums: new Map() }) }), /its APKBUILD names no source/);
  await assert.rejects(
    originSource(BB, { get: server(bbRoutes()).get, readApkbuild: () => ({ sources: ["0001-fix.patch"], sums: new Map([["0001-fix.patch", sha512(PATCH)], ["busybox-1.37.0.tar.bz2", "0".repeat(128)]]) }) }),
    /its sha512sums names busybox-1\.37\.0\.tar\.bz2, which no source entry names/,
  );
  await assert.rejects(originSource(BB, { get: server(bbRoutes()).get, readApkbuild: () => ({ sources: ["0002-gone.patch"], sums: new Map([["0002-gone.patch", "0".repeat(128)]]) }) }), /0002-gone\.patch is not in the directory/);
  await assert.rejects(originSource(BB, { get: server(bbRoutes()).get, readApkbuild: () => ({ sources: ["0001-fix.patch"], sums: new Map([["0001-fix.patch", "0".repeat(128)]]) }) }), /0001-fix\.patch does not match its sha512sums entry/);
  // A local source named through a link of the directory is read through it.
  const linked = await originSource(BB, { get: server(bbRoutes()).get, readApkbuild: () => ({ sources: ["busybox.post-upgrade"], sums: new Map([["busybox.post-upgrade", sha512(Buffer.from("script"))]]) }) });
  assert.ok(linked.record.includes("aports/main/busybox/busybox.post-upgrade"));
});

test("the asset holds SOURCES and each origin under one directory; an image is checked against it, failing on a package that asks for its source outside it", async () => {
  const origin = await originSource(BB, { get: server(bbRoutes({ "https://busybox.net/busybox-1.37.0.tar.bz2": UPSTREAM })).get, readApkbuild: sources() });
  const asset = assetTar("1.2.3", [origin]);
  const names = readTar(asset).map((e) => e.name);
  assert.ok(names.includes("cyberguard-image-sources-1.2.3/SOURCES"));
  assert.ok(names.includes("cyberguard-image-sources-1.2.3/3.24-stable/busybox-1.37.0-r31/distfiles/busybox-1.37.0.tar.bz2"));
  assert.deepEqual([...assetOrigins(asset)], ["3.24-stable/busybox-1.37.0-r31"]);
  assert.ok(assetTar("1.2.3", [origin]).equals(asset), "the same asset twice");
  const facts = (...blocks) => [{ name: "etc/alpine-release", data: Buffer.from("3.24.3") }, { name: "lib/apk/db/installed", data: Buffer.from(db(...blocks)) }];
  assert.deepEqual(missingFrom(assetOrigins(asset), rootFacts(facts(BUSYBOX, BINSH, MUSL))), []);
  checkImage(asset, facts(BUSYBOX, MUSL), "ingest");
  assert.throws(() => checkImage(asset, facts(BUSYBOX, BUNDLE), "ingest"), /^Error: ingest: the image-sources asset holds no source for ca-certificates-bundle 20261020-r0 \(origin ca-certificates, MPL-2\.0 AND MIT\)$/);
  assert.throws(() => checkImage(asset, facts({ ...BUSYBOX, V: "1.37.0-r32" }), "ingest"), /busybox 1\.37\.0-r32/);
  assert.throws(() => checkImage(asset, [{ name: "etc/alpine-release", data: Buffer.from("3.23.7") }, { name: "lib/apk/db/installed", data: Buffer.from(db(BUSYBOX)) }], "proxy"), /proxy: .*busybox 1\.37\.0-r31/);
});

test("an OCI layout's linux/amd64 image is read through its index, its layers in order; the command checks one", () => {
  const layout = join(root, "layout");
  const blob = (bytes) => {
    const digest = `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
    mkdirSync(join(layout, "blobs", "sha256"), { recursive: true });
    writeFileSync(join(layout, "blobs", "sha256", digest.slice(7)), bytes);
    return digest;
  };
  const base = gzipSync(writeTar({ "etc/alpine-release": Buffer.from("3.24.3\n"), "lib/apk/db/installed": Buffer.from(db(MUSL)) }));
  const upper = gzipSync(writeTar({ "lib/apk/db/installed": Buffer.from(db(MUSL, BUNDLE)) }));
  const manifest = Buffer.from(JSON.stringify({ mediaType: "application/vnd.oci.image.manifest.v1+json", layers: [{ digest: blob(base) }, { digest: blob(upper) }] }));
  const index = Buffer.from(JSON.stringify({ mediaType: "application/vnd.oci.image.index.v1+json", manifests: [{ mediaType: "application/vnd.oci.image.manifest.v1+json", digest: blob(manifest), platform: { os: "linux", architecture: "amd64" } }] }));
  writeFileSync(join(layout, "index.json"), JSON.stringify({ manifests: [{ mediaType: "application/vnd.oci.image.index.v1+json", digest: blob(index) }] }));
  const facts = rootFacts(layoutEntries(layout));
  assert.deepEqual(facts.packages.map((p) => p.name), ["ca-certificates-bundle", "musl"]);
  const asset = join(root, "asset.tar");
  writeFileSync(asset, assetTar("1.2.3", []));
  const r = run(process.execPath, [SCRIPT, "check", "--asset", asset, "--layout", layout]);
  assert.equal(r.status, 1, r.stdout);
  assert.match(r.stderr, /the image-sources asset holds no source for ca-certificates-bundle 20261020-r0/);
  const usage = run(process.execPath, [SCRIPT]);
  assert.equal(usage.status, 2);
  assert.match(usage.stderr, /^usage: image-sources\.mjs make/);
});
