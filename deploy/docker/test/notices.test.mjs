// SPEC-023 §Data contracts §2, its Amendment 2026-10-26, item 2 (debt #129): the generator of
// an image's THIRD-PARTY-NOTICES, over fixtures. That each image carries the file, naming its
// base image and each package directory of its node_modules, is images.test.mjs's. SPEC-029
// §Data contracts §3 (debt #130): the packages Next vendors under its dist/compiled, against the
// reviewed table, here over fixtures and over the installed next; MPL's scope; the licence files
// read as UTF-8.
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { fontNames, licenceText, packageDirs, render, vendoredPackages } from "../../../.github/scripts/third-party-notices.mjs";
import { REPO, run } from "./lib.mjs";

const SCRIPT = join(REPO, ".github", "scripts", "third-party-notices.mjs");
const root = mkdtempSync(join(tmpdir(), "cg-notices-"));
after(() => rmSync(root, { recursive: true, force: true }));

/** Writes a package directory: its manifest and the files given, as { name: text }. */
function pkg(dir, manifest, files = {}) {
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "package.json"), JSON.stringify(manifest));
  for (const [name, text] of Object.entries(files)) writeFileSync(join(dir, name), text);
  return dir;
}

/** A node_modules as pnpm lays it out: its store, a link to a package in it, a scope. */
function modules(name, packages) {
  const nm = join(root, name, "node_modules");
  for (const [id, manifest, files] of packages) {
    pkg(join(nm, ".pnpm", id, "node_modules", manifest.name), manifest, files);
  }
  return nm;
}

const TEXTS = new Map([
  ["MIT", "MIT License\n\nThe MIT text.\n"],
  ["ISC", "ISC License\n\nThe ISC text.\n"],
]);
const BASE = "node:22@sha256:0000";
const opts = { image: "test", base: BASE, baseSoftware: "Node.js and the Alpine Linux packages", texts: TEXTS };

test("each package directory once, through pnpm's store, a link to it and a scope; .bin and a manifest without a name aside", () => {
  const nm = modules("dirs", [
    ["a@1.0.0", { name: "a", version: "1.0.0" }],
    ["@s+b@2.0.0", { name: "@s/b", version: "2.0.0" }],
  ]);
  // A link beside the store, as a hoisted package is, to a package the store holds.
  symlinkSync(join(nm, ".pnpm", "a@1.0.0", "node_modules", "a"), join(nm, "a"), "junction");
  pkg(join(nm, ".pnpm", "a@1.0.0", "node_modules", "a", "node_modules", "c"), { name: "c", version: "3.0.0" });
  mkdirSync(join(nm, ".bin"));
  pkg(join(nm, ".pnpm", "x@0.0.0", "node_modules", "x"), { private: true });
  const found = packageDirs(nm).map((p) => `${p.manifest.name} ${p.manifest.version}`);
  assert.deepEqual(found.sort(), ["@s/b 2.0.0", "a 1.0.0", "c 3.0.0"]);
});

test("a package's licence and notice files, at any depth outside its node_modules, follow its name, licence, author and repository", () => {
  const dir = pkg(
    join(root, "files", "p"),
    { name: "p", version: "1.2.3", license: "MIT", author: { name: "Ann", email: "ann@example.test" }, repository: { url: "git+https://example.test/p.git" } },
    {
      LICENSE: "Copyright (c) 2020 Ann\r\n\r\nThe MIT text.\r\n",
      "NOTICE.md": "A notice.",
      "CopyrightNotice.txt": "Copyright (c) Ann's employer.",
      "ThirdPartyNoticeText.txt": "Notices of what p bundles.",
      "MIT.LICENSE": "A second licence file.",
      "license.js": "code",
      "notice.css": "a style",
      "README.md": "Not a licence.",
    },
  );
  pkg(join(dir, "sub"), {}, { COPYING: "The copying file." });
  pkg(join(dir, "node_modules", "q"), { name: "q", version: "1.0.0" }, { LICENSE: "Not p's." });
  const { text, errors } = render({ ...opts, packages: [{ name: "p", version: "1.2.3", manifest: JSON.parse(readFileSync(join(dir, "package.json"), "utf8")), dir }] });
  assert.deepEqual(errors, []);
  const lines = text.split("\n");
  const at = lines.indexOf("p 1.2.3");
  assert.ok(at > 0, text);
  assert.deepEqual(lines.slice(at, at + 4), ["p 1.2.3", "Licence: MIT", "Author: Ann <ann@example.test>", "Repository: git+https://example.test/p.git"]);
  assert.ok(text.includes("--- LICENSE ---\nCopyright (c) 2020 Ann\n\nThe MIT text."), text);
  assert.ok(text.includes("--- NOTICE.md ---\nA notice."));
  assert.ok(text.includes("--- sub/COPYING ---\nThe copying file."));
  assert.ok(text.includes("--- CopyrightNotice.txt ---\nCopyright (c) Ann's employer."));
  assert.ok(text.includes("--- ThirdPartyNoticeText.txt ---\nNotices of what p bundles."));
  assert.ok(text.includes("--- MIT.LICENSE ---\nA second licence file."));
  for (const other of ["license.js", "notice.css", "README.md", "Not p's.", "Not a licence."]) {
    assert.ok(!text.includes(other), `${other} in:\n${text}`);
  }
  assert.ok(lines.includes(`Base image: ${BASE}`));
  assert.ok(text.includes("(Node.js and the Alpine Linux packages) is distributed as its publisher distributes"));
});

test("a manifest's homepage is not given as its repository, and a package without an author gets no author line", () => {
  const manifest = { name: "h", version: "1.0.0", license: "MIT", homepage: "https://example.test/h" };
  const dir = pkg(join(root, "homepage", "h"), manifest);
  const { text, errors } = render({ ...opts, packages: [{ name: "h", version: "1.0.0", manifest, dir }] });
  assert.deepEqual(errors, []);
  const lines = text.split("\n");
  const at = lines.indexOf("h 1.0.0");
  assert.deepEqual(lines.slice(at, at + 4), [
    "h 1.0.0",
    "Licence: MIT",
    "",
    "The package holds no licence file. The text of MIT follows at the end of",
  ]);
  assert.ok(!text.includes("https://example.test/h"), text);
  assert.ok(!/author/i.test(text.slice(text.indexOf("h 1.0.0"))), text);
});

test("a package that holds no licence file is named so, and the text of its declared licence follows once", () => {
  const packages = ["m1", "m2"].map((name) => {
    const manifest = { name, version: "1.0.0", license: "MIT" };
    return { name, version: "1.0.0", manifest, dir: pkg(join(root, "none", name), manifest) };
  });
  const manifest = { name: "i", version: "1.0.0", license: "(ISC OR MIT)" };
  packages.push({ name: "i", version: "1.0.0", manifest, dir: pkg(join(root, "none", "i"), manifest) });
  const { text, errors } = render({ ...opts, packages });
  assert.deepEqual(errors, []);
  assert.equal(text.split("The package holds no licence file.").length - 1, 3);
  assert.equal(text.split("The MIT text.").length - 1, 1, text);
  assert.equal(text.split("The ISC text.").length - 1, 1, text);
});

test("CyberGuard's own packages are left out, and a package at one version is named once", () => {
  const manifest = { name: "d", version: "1.0.0", license: "MIT" };
  const dir = pkg(join(root, "own", "d"), manifest, { LICENSE: "D's licence." });
  const own = { name: "@cyberguard/x", version: "0.0.0", manifest: { name: "@cyberguard/x" }, dir };
  const { text, errors } = render({ ...opts, packages: [own, { name: "d", version: "1.0.0", manifest, dir }, { name: "d", version: "1.0.0", manifest, dir }] });
  assert.deepEqual(errors, []);
  assert.ok(!text.includes("@cyberguard/x"));
  assert.equal(text.split("\n").filter((l) => l === "d 1.0.0").length, 1);
  assert.match(text, /^The Node packages named below: 1\. They are those of the image's node_modules\.$/m);
  // With the application's production dependencies (--pnpm), the file says so.
  const bundled = render({ ...opts, bundled: true, packages: [{ name: "d", version: "1.0.0", manifest, dir }] }).text;
  assert.match(
    bundled,
    /^The Node packages named below: 1\. They are those of the image's node_modules and the application's production dependencies, whose code its compiled bundles may carry\.$/m,
  );
});

test("the build fails, naming each package, when one holds no licence file and declares no licence, or one whose text it does not hold", () => {
  const nm = modules("refused", [
    ["ok@1.0.0", { name: "ok", version: "1.0.0", license: "MIT" }, { LICENSE: "Fine." }],
    ["bare@1.0.0", { name: "bare", version: "1.0.0" }],
    ["odd@2.0.0", { name: "odd", version: "2.0.0", license: "MIT AND WTFPL" }],
  ]);
  const out = join(root, "refused", "THIRD-PARTY-NOTICES");
  const args = [SCRIPT, "--image", "test", "--base", BASE, "--base-software", "Node.js", "--modules", nm, "--out", out];
  const r = run(process.execPath, args);
  assert.equal(r.status, 1, r.stderr);
  assert.match(r.stderr, /^third-party notices: bare@1\.0\.0: no licence file, and no declared licence$/m);
  assert.match(r.stderr, /^third-party notices: odd@2\.0\.0: no licence file, and no text held for WTFPL$/m);
  assert.doesNotMatch(r.stderr, /ok@1\.0\.0/);
  assert.equal(existsSync(out), false);
});

test("with --sources, a package's files are read there, at its path below --modules; one that is not there fails the build", () => {
  // The dashboard's standalone tree: each package's manifest and code, without its licence.
  const nm = modules("standalone", [
    ["s@1.0.0", { name: "s", version: "1.0.0", license: "MIT" }],
    ["t@1.0.0", { name: "t", version: "1.0.0", license: "MIT" }],
  ]);
  // The install it was traced from, at the same paths: s's licence; t is not there.
  const sources = join(root, "install", "node_modules");
  pkg(join(sources, ".pnpm", "s@1.0.0", "node_modules", "s"), { name: "s", version: "1.0.0", license: "MIT" }, { LICENSE: "S's licence." });
  const out = join(root, "standalone", "THIRD-PARTY-NOTICES");
  const args = [SCRIPT, "--image", "test", "--base", BASE, "--base-software", "Node.js", "--modules", nm, "--sources", sources, "--out", out];
  const r = run(process.execPath, args);
  assert.equal(r.status, 1, r.stderr);
  assert.match(r.stderr, /^third-party notices: t@1\.0\.0: its files are not at .*t$/m);
  assert.doesNotMatch(r.stderr, /s@1\.0\.0/);
  assert.equal(existsSync(out), false);
  pkg(join(sources, ".pnpm", "t@1.0.0", "node_modules", "t"), { name: "t", version: "1.0.0", license: "MIT" }, { LICENSE: "T's licence." });
  const again = run(process.execPath, args);
  assert.equal(again.status, 0, again.stderr);
  const text = readFileSync(out, "utf8");
  assert.ok(text.includes("--- LICENSE ---\nS's licence."), text);
  assert.ok(text.includes("--- LICENSE ---\nT's licence."), text);
});

test("with --pnpm, each package `pnpm licenses list --json` lists is named, from its path", () => {
  const nm = modules("pnpm", [["ok@1.0.0", { name: "ok", version: "1.0.0", license: "MIT" }, { LICENSE: "Fine." }]]);
  const bundledDir = pkg(join(root, "pnpm", "bundled"), { name: "bundled", version: "4.5.6", license: "ISC" }, { LICENSE: "Bundled's licence." });
  const list = join(root, "pnpm", "licences.json");
  writeFileSync(list, JSON.stringify({ ISC: [{ name: "bundled", versions: ["4.5.6"], paths: [bundledDir] }] }));
  const out = join(root, "pnpm", "THIRD-PARTY-NOTICES");
  const r = run(process.execPath, [SCRIPT, "--image", "test", "--base", BASE, "--base-software", "Node.js", "--modules", nm, "--pnpm", list, "--out", out]);
  assert.equal(r.status, 0, r.stderr);
  const lines = readFileSync(out, "utf8").split("\n");
  assert.ok(lines.includes("ok 1.0.0") && lines.includes("bundled 4.5.6"), lines.join("\n"));
  assert.ok(lines.includes("Bundled's licence."));
  assert.ok(lines.some((l) => l.endsWith("and the application's production dependencies, whose code its compiled bundles may carry.")));
});

test("run over a node_modules whose packages it can attribute, it writes the file", () => {
  const nm = modules("written", [["ok@1.0.0", { name: "ok", version: "1.0.0", license: "MIT" }, { LICENSE: "Fine." }]]);
  const out = join(root, "written", "THIRD-PARTY-NOTICES");
  const r = run(process.execPath, [SCRIPT, "--image", "test", "--base", BASE, "--base-software", "Node.js", "--modules", nm, "--out", out]);
  assert.equal(r.status, 0, r.stderr);
  const text = readFileSync(out, "utf8");
  assert.ok(text.startsWith("Third-party notices: CyberGuard test\n"));
  assert.ok(text.split("\n").includes("ok 1.0.0"));
  assert.ok(text.includes("--- LICENSE ---\nFine."));
});

// SPEC-029 §Data contracts §3 (debt #130).

const MORE_TEXTS = new Map([
  ...TEXTS,
  ["BSD-3-Clause", "Redistribution and use: the BSD-3-Clause text.\n"],
  ["OFL-1.1", "SIL OPEN FONT LICENSE: the OFL-1.1 text.\n"],
  ["MPL-2.0", "Mozilla Public License: the MPL-2.0 text.\n"],
]);
const MPL = "Mozilla Public License Version 2.0\n==================================\n\nThe MPL text.\n";

test("a licence file is given as UTF-8, its byte order mark dropped and its line endings LF; one that is not UTF-8 fails the build, naming it", () => {
  const bom = Buffer.from([0xef, 0xbb, 0xbf]);
  assert.equal(licenceText(Buffer.concat([bom, Buffer.from("A\r\nB\rC\n")]), "x"), "A\nB\nC\n");
  assert.throws(() => licenceText(Buffer.from([0x43, 0x6f, 0x70, 0x79, 0xa9]), "p's LICENSE"), /^Error: p's LICENSE is not valid UTF-8$/);
  const dir = pkg(join(root, "latin1", "l"), { name: "l", version: "1.0.0", license: "MIT" });
  writeFileSync(join(dir, "LICENSE"), Buffer.from([0x28, 0x63, 0x29, 0x20, 0xa9]));
  const { errors } = render({ ...opts, packages: [{ name: "l", version: "1.0.0", manifest: { name: "l", version: "1.0.0", license: "MIT" }, dir }] });
  assert.deepEqual(errors, ["l@1.0.0: LICENSE is not valid UTF-8"]);
});

test("a Node package under MPL names its own published source, the npm registry's package; another does not", () => {
  const declared = { name: "@s/declared", version: "1.2.3", license: "MPL-2.0" };
  // The licence's name anywhere in the file, after a copyright line.
  const byText = { name: "bytext", version: "4.5.6", license: "SEE LICENSE IN LICENSE" };
  const MPL = "Copyright (c) 2021 Its authors.\n\nMozilla Public License Version 2.0\nThe MPL text.\n";
  const other = { name: "other", version: "1.0.0", license: "MIT" };
  const packages = [
    { name: declared.name, version: declared.version, manifest: declared, dir: pkg(join(root, "mpl", "declared"), declared, { LICENSE: MPL }) },
    { name: byText.name, version: byText.version, manifest: byText, dir: pkg(join(root, "mpl", "bytext"), byText, { LICENSE: MPL }) },
    { name: other.name, version: other.version, manifest: other, dir: pkg(join(root, "mpl", "other"), other, { LICENSE: "MIT text" }) },
  ];
  const { text, errors } = render({ ...opts, packages });
  assert.deepEqual(errors, []);
  const lines = text.split("\n");
  assert.ok(lines.includes("Source: @s/declared 1.2.3, the package's own published source, as the npm registry publishes it: https://registry.npmjs.org/@s/declared/-/declared-1.2.3.tgz"), text);
  assert.ok(lines.includes("Source: bytext 4.5.6, the package's own published source, as the npm registry publishes it: https://registry.npmjs.org/bytext/-/bytext-4.5.6.tgz"), text);
  assert.equal(lines.filter((l) => l.startsWith("Source: ")).length, 2);
});

/** A TrueType font holding only a name table, its records Windows Unicode English (US) ones. */
function font(names) {
  const ids = Object.keys(names).map(Number).sort((a, b) => a - b);
  const strings = ids.map((id) => Buffer.from(names[id], "utf16le").swap16());
  const header = 6 + 12 * ids.length;
  const table = Buffer.alloc(header + strings.reduce((n, s) => n + s.length, 0));
  table.writeUInt16BE(0, 0);
  table.writeUInt16BE(ids.length, 2);
  table.writeUInt16BE(header, 4);
  let at = 0;
  for (const [i, id] of ids.entries()) {
    const r = 6 + 12 * i;
    table.writeUInt16BE(3, r);
    table.writeUInt16BE(1, r + 2);
    table.writeUInt16BE(0x409, r + 4);
    table.writeUInt16BE(id, r + 6);
    table.writeUInt16BE(strings[i].length, r + 8);
    table.writeUInt16BE(at, r + 10);
    strings[i].copy(table, header + at);
    at += strings[i].length;
  }
  const directory = Buffer.alloc(28);
  directory.writeUInt32BE(0x00010000, 0);
  directory.writeUInt16BE(1, 4);
  directory.write("name", 12, "latin1");
  directory.writeUInt32BE(28, 20);
  directory.writeUInt32BE(table.length, 24);
  return Buffer.concat([directory, table]);
}

test("a font's name table is read: its copyright, licence description and licence URL; a file that is not a font is refused", () => {
  const names = fontNames(font({ 0: "Copyright 2020 Someone.", 1: "Some Sans", 14: "https://openfontlicense.org" }));
  assert.equal(names[0], "Copyright 2020 Someone.");
  assert.equal(names[14], "https://openfontlicense.org");
  assert.equal(names[13], undefined);
  assert.throws(() => fontNames(Buffer.from("wOF2 not a TrueType font")), /not a TrueType or OpenType font/);
  assert.throws(() => fontNames(font({ 0: "x" }).subarray(0, 40)), /name table/);
});

/** A vendored directory below `base`: its manifest (none when null) and its files, as { name: text or bytes }. */
function vend(base, rel, manifest, files = {}) {
  const dir = join(base, ...rel.split("/"));
  mkdirSync(dir, { recursive: true });
  if (manifest !== null) writeFileSync(join(dir, "package.json"), JSON.stringify(manifest));
  for (const [name, text] of Object.entries(files)) writeFileSync(join(dir, name), text);
  return dir;
}

const OF = { name: "next", version: "15.0.0" };
const TABLE = {
  package: "next",
  version: "15.0.0",
  directory: "dist/compiled",
  packages: {
    bare: { name: "bare", licence: "MIT", upstream: "bare 1.0.0 on the npm registry", statement: "its package.json declares MIT", copyright: ["Copyright (c) 2013 Bare's author"] },
  },
  sources: {
    "@v/og": { name: "@v/og", version: "0.7.2", source: "https://registry.npmjs.org/@v/og/-/og-0.7.2.tgz", integrity: "sha512-og" },
    "@v/og/sat": { name: "sat", version: "0.15.2", source: "https://registry.npmjs.org/sat/-/sat-0.15.2.tgz", integrity: "sha512-sat" },
  },
  files: {
    "@v/og/font.ttf": { licence: "OFL-1.1", nameTable: { 13: null, 14: "http://scripts.sil.org/OFL" }, upstream: "Some Sans, from its foundry" },
  },
};

/** A dist/compiled with one of each kind of vendored directory SPEC-029 §3 names. */
function compiled(name) {
  const base = join(root, "vendored", name);
  vend(base, "acorn", { name: "acorn", license: "MIT" }, { LICENSE: "Acorn's licence." });
  vend(base, "@s/accept", { name: "@s/accept", main: "index.js", license: "BSD-3-Clause" }, { "index.js": "code" });
  vend(base, "versioned", { name: "versioned", version: "1.2.3", license: "MIT", author: "Ann" });
  vend(base, "runtime", { name: "@b/runtime", version: "7.0.0", license: "MIT" }, { LICENSE: "Runtime's licence." });
  vend(base, "runtime/helpers/esm", { type: "module", dependencies: {} }, { "a.js": "code" });
  vend(base, "hash/sha256", { name: "hash", license: "MIT" }, { LICENSE: "Hash's licence." });
  vend(base, "react", { name: "react-builtin" }, { LICENSE: "React's licence." });
  vend(base, "bare", { name: "bare", main: "x.json" }, { "x.json": "{}" });
  vend(base, "@v/og", { name: "@v/og", version: "0.7.2", license: "MPL-2.0" }, { LICENSE: MPL, "font.ttf": font({ 0: "Copyright 2015 The Font's Author.", 14: "http://scripts.sil.org/OFL" }) });
  vend(base, "@v/og/sat", null, { LICENSE: MPL, "index.d.ts": "types" });
  vend(base, "@v/og/emoji", null, { "index.d.ts": "types" });
  return base;
}

test("each vendored directory is named, with its name, version, licence and files' texts, or its licence's standard text, the table's and the font's", () => {
  const { entries, errors } = vendoredPackages(compiled("all"), TABLE, MORE_TEXTS, OF);
  assert.deepEqual(errors, []);
  assert.deepEqual(
    entries.map((e) => e.rel),
    ["@s/accept", "@v/og", "@v/og/sat", "acorn", "bare", "hash/sha256", "react", "runtime", "versioned"],
  );
  const { text, errors: renderErrors } = render({ ...opts, texts: MORE_TEXTS, packages: [], vendored: { of: OF, directory: "dist/compiled", entries } });
  assert.deepEqual(renderErrors, []);
  const lines = text.split("\n");
  const entry = (rel) => {
    const at = lines.indexOf(`next 15.0.0: dist/compiled/${rel}`);
    assert.ok(at > 0, `${rel} is not named:\n${text}`);
    const end = lines.findIndex((l, i) => i > at && l === "=".repeat(78));
    return lines.slice(at, end === -1 ? undefined : end).join("\n");
  };
  assert.match(text, /^The packages next 15\.0\.0 vendors under its dist\/compiled: 9\.$/m);
  // A package with a licence file: its texts; its version when its package.json gives one.
  assert.match(entry("acorn"), /^Package: acorn, its package\.json stating no version\nLicence: MIT\n\n--- LICENSE ---\nAcorn's licence\.$/m);
  assert.match(entry("versioned"), /^Package: versioned 1\.2\.3\nLicence: MIT\nAuthor: Ann\nIts package\.json states no copyright\.\n\nThe directory holds no licence file\. The text of MIT follows at the end of this file\.$/m);
  // A package with no licence file: its declared licence's standard text, its copyright stated as none.
  assert.match(entry("@s/accept"), /^Licence: BSD-3-Clause\nIts package\.json states no copyright\.\n\nThe directory holds no licence file\. The text of BSD-3-Clause follows at the end of this file\.$/m);
  // A directory whose package.json names no package and no licence is part of its nearest ancestor.
  assert.match(entry("runtime"), /^Includes dist\/compiled\/runtime\/helpers\/esm, whose package\.json names no package and no licence\.$/m);
  assert.ok(!lines.includes("next 15.0.0: dist/compiled/runtime/helpers/esm"));
  // A package with a licence file and no declared licence.
  assert.match(entry("react"), /^Package: react-builtin, its package\.json stating no version\nLicence: none declared\n\n--- LICENSE ---\nReact's licence\.$/m);
  // The reviewed table's package: its upstream, the licence that upstream states, its copyright.
  assert.match(
    entry("bare"),
    /^Licence: MIT, as its upstream states it \(the repository's reviewed table\)\nUpstream: bare 1\.0\.0 on the npm registry\nStatement: its package\.json declares MIT\nCopyright \(c\) 2013 Bare's author\n\nThe directory holds no licence file\. The text of MIT follows at the end of this file\.$/m,
  );
  // A directory with a licence file and no package.json, and MPL's source, from the table.
  assert.match(
    entry("@v/og/sat"),
    /^Package: none, the directory holding a licence file and no package\.json\nLicence: none declared\nSource: sat 0\.15\.2, the package's own published source: https:\/\/registry\.npmjs\.org\/sat\/-\/sat-0\.15\.2\.tgz \(sha512-sat\)\n\n--- LICENSE ---\nMozilla Public License Version 2\.0$/m,
  );
  assert.match(entry("@v/og"), /^Source: @v\/og 0\.7\.2, the package's own published source: https:\/\/registry\.npmjs\.org\/@v\/og\/-\/og-0\.7\.2\.tgz \(sha512-og\)$/m);
  // The font, under a licence of its own: as its name table states it, with its copyright.
  assert.match(
    entry("@v/og"),
    /^--- font\.ttf, a font under a licence of its own ---\nLicence: OFL-1\.1, as its name table states it \(licence URL http:\/\/scripts\.sil\.org\/OFL\) and the reviewed table records it\nCopyright: Copyright 2015 The Font's Author\.\nUpstream: Some Sans, from its foundry\nThe text of OFL-1\.1 follows at the end of this file\.$/m,
  );
  // Nested entries' files stay theirs; a directory without either is no entry.
  assert.equal(entry("@v/og").split("Mozilla Public License Version 2.0").length - 1, 1);
  assert.equal(entry("hash/sha256").includes("Hash's licence."), true);
  assert.ok(!lines.some((l) => l.endsWith("dist/compiled/@v/og/emoji")));
  // Each standard text once, at the end.
  for (const id of ["MIT", "BSD-3-Clause", "OFL-1.1"]) {
    assert.equal(text.split(MORE_TEXTS.get(id).trimEnd()).length - 1, 1, id);
  }
});

test("the vendoring package's own entry leaves out the files of its vendored directory, which their entries give", () => {
  const dir = pkg(join(root, "own-next", "next"), { name: "next", version: "15.0.0", license: "MIT" }, { "license.md": "Next's licence." });
  vend(join(dir, "dist", "compiled"), "acorn", { name: "acorn", license: "MIT" }, { LICENSE: "Acorn's licence." });
  const { entries, errors } = vendoredPackages(join(dir, "dist", "compiled"), TABLE_ONLY(), MORE_TEXTS, OF);
  assert.deepEqual(errors, []);
  const { text } = render({ ...opts, packages: [{ name: "next", version: "15.0.0", manifest: { name: "next", version: "15.0.0", license: "MIT" }, dir }], vendored: { of: OF, directory: "dist/compiled", entries } });
  assert.equal(text.split("Acorn's licence.").length - 1, 1, text);
  assert.ok(text.includes("--- license.md ---\nNext's licence."));
  assert.ok(text.includes("Its packages vendored under dist/compiled are named below, each with its own files."));
});

/** The table with no entries, for a dist/compiled that needs none. */
function TABLE_ONLY() {
  return { package: "next", version: "15.0.0", directory: "dist/compiled", packages: {}, sources: {}, files: {} };
}

test("a vendored directory in none of §3's cases fails the build, as do a stale or mismatched table entry and a font or an MPL package the table does not cover", () => {
  const cases = [
    ["no licence, no file, not in the table", (b) => vend(b, "orphan", { name: "orphan" }), TABLE_ONLY(), /^dist\/compiled\/orphan: no licence file, no declared licence, and not in the reviewed table$/],
    ["a declared licence with no standard text", (b) => vend(b, "odd", { name: "odd", license: "WTFPL" }), TABLE_ONLY(), /^dist\/compiled\/odd: no licence file, and no text held for WTFPL$/],
    ["a manifest that names no package but a licence", (b) => vend(b, "nameless", { license: "MIT" }), TABLE_ONLY(), /^dist\/compiled\/nameless: its package\.json names no package but a licence$/],
    ["a manifest that is not JSON", (b) => writeFileSync(join(vend(b, "broken", null), "package.json"), "{"), TABLE_ONLY(), /^dist\/compiled\/broken: its package\.json is not JSON$/],
    ["a part with no ancestor package", (b) => vend(b, "loose/esm", { type: "module" }), TABLE_ONLY(), /^dist\/compiled\/loose\/esm: its package\.json names no package and no licence, and no package holds it$/],
    ["a font the table does not name", (b) => vend(b, "f", { name: "f", license: "MIT" }, { LICENSE: "F.", "x.otf": font({ 14: "http://scripts.sil.org/OFL" }) }), TABLE_ONLY(), /^dist\/compiled\/f\/x\.otf: a font the reviewed table does not name$/],
    ["a font whose name table states another licence", (b) => vend(b, "@v/og", { name: "@v/og", version: "0.7.2", license: "MIT" }, { LICENSE: "MIT text", "font.ttf": font({ 14: "https://example.test/other" }) }), { ...TABLE_ONLY(), files: TABLE.files }, /^dist\/compiled\/@v\/og\/font\.ttf: its name table's licence \(13: null, 14: "https:\/\/example\.test\/other"\) is not the reviewed table's \(13: null, 14: "http:\/\/scripts\.sil\.org\/OFL"\)$/],
    ["an MPL package without a source in the table", (b) => vend(b, "m", { name: "m", license: "MPL-2.0" }, { LICENSE: MPL }), TABLE_ONLY(), /^dist\/compiled\/m: under MPL, and the reviewed table names no source for it$/],
    ["a table source of another version", (b) => vend(b, "@v/og", { name: "@v/og", version: "0.8.0", license: "MPL-2.0" }, { LICENSE: MPL }), { ...TABLE_ONLY(), sources: { "@v/og": TABLE.sources["@v/og"] } }, /^dist\/compiled\/@v\/og: the reviewed table's source is @v\/og 0\.7\.2, not @v\/og 0\.8\.0$/],
    ["a table entry for a directory that is not there", () => {}, { ...TABLE_ONLY(), packages: TABLE.packages }, /^the reviewed table names dist\/compiled\/bare, which is not a vendored package without a licence file or a declared licence named bare$/],
    ["a table of another version of next", () => {}, { ...TABLE_ONLY(), version: "15.0.1" }, /^the reviewed table is next 15\.0\.1's, not next 15\.0\.0's$/],
    ["a symbolic link", (b) => symlinkSync(vend(b, "real", { name: "real", license: "MIT" }, { LICENSE: "R." }), join(b, "link"), "junction"), TABLE_ONLY(), /^dist\/compiled\/link: a symbolic link$/],
  ];
  for (const [what, make, table, error] of cases) {
    const base = join(root, "refused", what.replaceAll(" ", "-"));
    mkdirSync(base, { recursive: true });
    make(base);
    const { errors } = vendoredPackages(base, table, MORE_TEXTS, OF);
    assert.ok(errors.some((e) => error.test(e)), `${what}: ${JSON.stringify(errors)}`);
  }
});

test("with --vendored, the dashboard's case: next's vendored packages are read where next's files are, and a table of another package version fails the build", () => {
  const nm = modules("cli-vendored", [["next@15.0.0", { name: "next", version: "15.0.0", license: "MIT" }, { "license.md": "Next's licence." }]]);
  const next = join(nm, ".pnpm", "next@15.0.0", "node_modules", "next");
  vend(join(next, "dist", "compiled"), "acorn", { name: "acorn", license: "MIT" }, { LICENSE: "Acorn's licence." });
  const table = join(root, "cli-vendored", "table.json");
  writeFileSync(table, JSON.stringify(TABLE_ONLY()));
  const out = join(root, "cli-vendored", "THIRD-PARTY-NOTICES");
  const args = [SCRIPT, "--image", "test", "--base", BASE, "--base-software", "Node.js", "--modules", nm, "--vendored", table, "--out", out];
  const r = run(process.execPath, args);
  assert.equal(r.status, 0, r.stderr);
  const lines = readFileSync(out, "utf8").split("\n");
  assert.ok(lines.includes("next 15.0.0: dist/compiled/acorn"));
  writeFileSync(table, JSON.stringify({ ...TABLE_ONLY(), version: "14.0.0" }));
  const stale = run(process.execPath, args);
  assert.equal(stale.status, 1);
  assert.match(stale.stderr, /^third-party notices: the reviewed table is next 14\.0\.0's, not next 15\.0\.0's$/m);
  writeFileSync(table, JSON.stringify({ ...TABLE_ONLY(), package: "absent" }));
  const absent = run(process.execPath, args);
  assert.equal(absent.status, 1);
  assert.match(absent.stderr, /^third-party notices: the reviewed table names absent, which the image does not ship at one version$/m);
});

// The installed next, the version the lockfile pins, against the committed table: the deploy
// gate and deploy-ci install the workspace before this file runs.
test("the installed next's vendored packages are all named with the committed table, and every entry of that table is used", () => {
  const next = realpathSync(join(REPO, "dashboard", "node_modules", "next"));
  const manifest = JSON.parse(readFileSync(join(next, "package.json"), "utf8"));
  const table = JSON.parse(readFileSync(join(REPO, ".github", "scripts", "vendored-licences.json"), "utf8"));
  const texts = new Map(
    readdirSync(join(REPO, ".github", "scripts", "licence-texts"))
      .filter((f) => f.endsWith(".txt"))
      .map((f) => [f.slice(0, -4), readFileSync(join(REPO, ".github", "scripts", "licence-texts", f), "utf8")]),
  );
  const { entries, errors } = vendoredPackages(join(next, "dist", "compiled"), table, texts, { name: "next", version: manifest.version });
  assert.deepEqual(errors, []);
  // This test's own count: each directory with a package.json naming a package, and each with a
  // licence file and no package.json.
  let expected = 0;
  const walk = (dir) => {
    const names = readdirSync(dir, { withFileTypes: true });
    const files = names.filter((e) => e.isFile()).map((e) => e.name);
    if (files.includes("package.json")) {
      if (typeof JSON.parse(readFileSync(join(dir, "package.json"), "utf8")).name === "string") expected += 1;
    } else if (files.some((f) => /licen[cs]e|copying|notice|copyright/i.test(f) && !/\.(c|m)?[jt]sx?$|\.(json|map|css|html?|wasm|ttf|otf|woff2?|eot)$/i.test(f))) {
      expected += 1;
    }
    for (const e of names) if (e.isDirectory()) walk(join(dir, e.name));
  };
  walk(join(next, "dist", "compiled"));
  assert.equal(entries.length, expected);
  for (const rel of [...Object.keys(table.packages), ...Object.keys(table.sources)]) {
    assert.ok(entries.some((e) => e.rel === rel), `${rel} is no entry`);
  }
  for (const rel of Object.keys(table.files)) {
    assert.ok(entries.some((e) => e.fonts.some((f) => `${e.rel}/${f.rel}` === rel)), `${rel} is no font`);
  }
});
