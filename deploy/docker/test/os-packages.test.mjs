// SPEC-029 §Data contracts §3 and §4 (debt #130): the section of an image's THIRD-PARTY-NOTICES
// that names the operating-system packages it holds, over databases made for it. That each image's
// notices name the packages its own database records is images.test.mjs's.
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { asksForSource, imageSourcesAsset, parseInstalled, renderOsPackages } from "../../../.github/scripts/os-packages.mjs";
import { REPO, run } from "./lib.mjs";

const NL = String.fromCharCode(10);
const SCRIPT = join(REPO, ".github", "scripts", "os-packages.mjs");
const root = mkdtempSync(join(tmpdir(), "cg-os-packages-"));
after(() => rmSync(root, { recursive: true, force: true }));

/** An apk installed database's text, one block per package, with the fields given. */
const db = (...blocks) => `${blocks.map((b) => Object.entries(b).map(([k, v]) => `${k}:${v}`).join(NL)).join(`${NL}${NL}`)}${NL}${NL}`;

const BUSYBOX = { C: "Q1abc=", P: "busybox", V: "1.37.0-r31", A: "x86_64", o: "busybox", L: "GPL-2.0-only", F: "bin", R: "busybox" };
const MUSL = { P: "musl", V: "1.2.6-r3", o: "musl", L: "MIT" };
const LIBGCC = { P: "libgcc", V: "15.2.0-r5", o: "gcc", L: "GPL-2.0-or-later AND LGPL-2.1-or-later" };
const BUNDLE = { P: "ca-certificates-bundle", V: "20261020-r0", o: "ca-certificates", L: "MPL-2.0 AND MIT" };

test("the database's packages are read with their version, origin and licence, sorted by name; CRLF and repeated fields aside", () => {
  const text = db(MUSL, BUSYBOX, LIBGCC).replaceAll(NL, `${String.fromCharCode(13)}${NL}`);
  assert.deepEqual(parseInstalled(text), [
    { name: "busybox", version: "1.37.0-r31", origin: "busybox", licence: "GPL-2.0-only" },
    { name: "libgcc", version: "15.2.0-r5", origin: "gcc", licence: "GPL-2.0-or-later AND LGPL-2.1-or-later" },
    { name: "musl", version: "1.2.6-r3", origin: "musl", licence: "MIT" },
  ]);
  assert.throws(() => parseInstalled(db({ P: "nolicence", V: "1-r0", o: "x" })), /^Error: a package of the database has no licence: nolicence$/);
  assert.throws(() => parseInstalled(db({ P: "noorigin", V: "1-r0", L: "MIT" })), /^Error: a package of the database has no origin: noorigin$/);
});

test("a licence asks for the source when GPL, LGPL, AGPL or MPL is among its terms", () => {
  for (const l of ["GPL-2.0-only", "GPL-2.0-or-later AND LGPL-2.1-or-later", "MPL-2.0 AND MIT", "BSD-3-Clause OR GPL-2.0-only", "LGPL-3.0-or-later", "AGPL-3.0-only", "GPLv2"]) {
    assert.equal(asksForSource(l), true, l);
  }
  for (const l of ["MIT", "BSD-2-Clause", "Apache-2.0", "Public Domain", "curl", "ISC"]) assert.equal(asksForSource(l), false, l);
});

test("the section names each package with its version, origin and licence, and the asset for each that asks for its source", () => {
  const text = renderOsPackages(parseInstalled(db(MUSL, BUSYBOX, LIBGCC, BUNDLE)), imageSourcesAsset("1.2.3"));
  const lines = text.split(NL);
  assert.equal(imageSourcesAsset("1.2.3"), "cyberguard-image-sources-1.2.3.tar");
  assert.ok(lines.includes("The operating-system packages the image holds: 4, as its package database,"), text);
  assert.deepEqual(lines.filter((l) => /^\S+ \S+, origin /.test(l)), [
    "busybox 1.37.0-r31, origin busybox, licence GPL-2.0-only; its source: cyberguard-image-sources-1.2.3.tar",
    "ca-certificates-bundle 20261020-r0, origin ca-certificates, licence MPL-2.0 AND MIT; its source: cyberguard-image-sources-1.2.3.tar",
    "libgcc 15.2.0-r5, origin gcc, licence GPL-2.0-or-later AND LGPL-2.1-or-later; its source: cyberguard-image-sources-1.2.3.tar",
    "musl 1.2.6-r3, origin musl, licence MIT",
  ]);
  assert.ok(text.startsWith(`${NL}${"=".repeat(78)}${NL}`) && text.endsWith(`MIT${NL}`));
});

test("the command writes the section for a database and a version, and fails on a database it cannot read", () => {
  const file = join(root, "installed");
  writeFileSync(file, db(BUSYBOX, MUSL));
  const r = run(process.execPath, [SCRIPT, "--installed", file, "--version", "0.0.0-ci"]);
  assert.equal(r.status, 0, r.stderr);
  assert.ok(r.stdout.includes("busybox 1.37.0-r31, origin busybox, licence GPL-2.0-only; its source: cyberguard-image-sources-0.0.0-ci.tar"));
  writeFileSync(file, db({ P: "bad", V: "1-r0" }));
  const bad = run(process.execPath, [SCRIPT, "--installed", file, "--version", "0.0.0-ci"]);
  assert.equal(bad.status, 1);
  assert.match(bad.stderr, /^os packages: a package of the database has no origin, licence: bad$/m);
  const usage = run(process.execPath, [SCRIPT, "--installed", file]);
  assert.equal(usage.status, 1);
  assert.match(usage.stderr, /^os packages: --installed and --version are required$/m);
});
