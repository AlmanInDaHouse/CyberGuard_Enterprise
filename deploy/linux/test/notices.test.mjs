// SPEC-043 linux_ac_012, [B] (§Operational §10, point 6): the package's `copyright`, written by
// .github/scripts/linux-notices.mjs with the code that writes Windows' (SPEC-029), whose own tests
// (deploy/windows/test/windows-notices.test.mjs) hold what the two share. Here are its parts on
// texts made for the test, and then the file that the recipe wrote, CG_TEST_NOTICES, against the
// licence check's list for this target and the crates' own folders. Without that variable the last
// one skips, unless CG_REQUIRE_PACKAGE=1, when it fails.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { cargoPackages, LINUX_ROOTS, LINUX_TARGET } from "../../../.github/scripts/check-licences.mjs";
import { linuxNotices, muslVersion, SELF_CONTAINED, textOf, unknownFiles } from "../../../.github/scripts/linux-notices.mjs";
import { crateNoticeFiles, crateTexts, normalizedText } from "../../../.github/scripts/windows-notices.mjs";

const REPO = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const NOTICES = process.env.CG_TEST_NOTICES;
const RECIPES = join(REPO, "deploy", "linux", "recipe", "notices");

const MIT = "MIT License\n\nPermission is hereby granted, free of charge.\n";
const APACHE = "Apache License\nVersion 2.0, January 2004\n";

/** The inputs of a file made for the test. */
function inputs(change = {}) {
  return {
    licence: "CyberGuard's licence\n",
    notice: "CyberGuard's notice\n",
    crates: [
      { name: "zeta", version: "1.0.0", licence: "MIT", files: [{ name: "LICENSE", text: MIT }] },
      { name: "alpha", version: "0.9.1", licence: "MIT OR Apache-2.0", files: [{ name: "LICENSE-APACHE", text: APACHE }, { name: "LICENSE-MIT", text: MIT }] },
    ],
    rust: {
      version: "1.93.0",
      copyright: [{ prose: "Copyright notices for The Rust Standard Library" }, { text: "a dependency's licence\n" }],
      licences: [{ name: "GCC-exception-3.1.txt", text: "GCC RUNTIME LIBRARY EXCEPTION\n" }, { name: "GPL-3.0-or-later.txt", text: "GNU GENERAL PUBLIC LICENSE\n" }, { name: "MIT.txt", text: MIT }],
    },
    musl: { version: "1.2.5", text: "musl as a whole is licensed\n" },
    libunwind: { version: "21.1.8", text: "The libunwind library is\n" },
    ...change,
  };
}

const count = (haystack, needle) => haystack.split(needle).length - 1;

test("the file holds CyberGuard's own, the crates', the standard library's and the C library's, in this order", () => {
  const text = linuxNotices(inputs());
  const at = ["CyberGuard's licence", "CyberGuard's notice", "2. Rust crates in cg-agent", "3. The Rust standard library", "4. The C library"].map((t) => text.indexOf(t));
  assert.ok(at.every((i) => i > 0), JSON.stringify(at));
  assert.deepEqual([...at].sort((a, b) => a - b), at);
  assert.match(text, /^2 crates, each with its declared licence/m);
  assert.match(text, /^alpha 0\.9\.1 \(MIT OR Apache-2\.0\): LICENSE-APACHE \[T1\], LICENSE-MIT \[T2\]\nzeta 1\.0\.0 \(MIT\): LICENSE \[T2\]$/m);
  assert.match(text, /^cg-agent is built with Rust 1\.93\.0, whose standard library it carries\. The toolchain's\nCOPYRIGHT-library\.html reads:$/m);
  // Each text once, and the two writes of the same inputs the same.
  assert.equal(count(text, "Permission is hereby granted, free of charge."), 1);
  assert.equal(linuxNotices(inputs()), text);
  assert.ok(!text.includes("\r"));
});

test("what the toolchain puts in is named with its version and its text", () => {
  const text = linuxNotices(inputs());
  const section = text.slice(text.indexOf("4. The C library"));
  const given = (id) => text.split(`---------- [${id}] ----------\n`)[1];
  for (const [line, licence] of [
    [/^musl 1\.2\.5, .* \(MIT\): COPYRIGHT \[(T\d+)\]$/m, "musl as a whole is licensed"],
    [/^LLVM 21\.1\.8's libunwind \(Apache-2\.0 WITH LLVM-exception\): LICENSE\.TXT \[(T\d+)\]$/m, "The libunwind library is"],
    [/^GCC's crtbegin and crtend \(GPL-3\.0-or-later WITH GCC-exception-3\.1\): GPL-3\.0-or-later\.txt \[(T\d+)\]/m, "GNU GENERAL PUBLIC LICENSE"],
    [/^GCC's crtbegin .*, GCC-exception-3\.1\.txt \[(T\d+)\]$/m, "GCC RUNTIME LIBRARY EXCEPTION"],
  ]) {
    const id = line.exec(section)?.[1];
    assert.ok(id, `${line}: ${section}`);
    assert.ok(given(id)?.startsWith(licence), String(line));
  }
  const bare = inputs();
  bare.rust.licences = bare.rust.licences.filter((l) => l.name === "MIT.txt");
  assert.throws(() => linuxNotices(bare), /the toolchain carries no licenses\/GPL-3\.0-or-later\.txt/);
});

test("a toolchain that puts in something else, or another version, is refused until its text is read", () => {
  assert.deepEqual(unknownFiles(Object.values(SELF_CONTAINED).flat()), []);
  assert.deepEqual(unknownFiles(["libc.a", "libgcc_eh.a"]), ["libgcc_eh.a"]);
  const library = (...versions) => Buffer.from(`!<arch>\0${versions.join("\0")}\0end`, "latin1");
  assert.equal(muslVersion(library("1.2.5")), "1.2.5");
  assert.equal(muslVersion(library("1.2.5", "1.2.5")), "1.2.5");
  assert.throws(() => muslVersion(library("2.41")), /says 0 versions of musl/);
  assert.throws(() => muslVersion(library("1.2.5", "1.2.6")), /says 2 versions of musl: 1\.2\.5, 1\.2\.6/);
  assert.match(textOf(RECIPES, "musl", "1.2.5"), /^musl as a whole is licensed under the following standard MIT license:/);
  assert.match(textOf(RECIPES, "libunwind", "21.1.8"), /The libunwind library is dual licensed/);
  assert.throws(() => textOf(RECIPES, "musl", "1.2.6"), /the toolchain carries musl 1\.2\.6, whose licence nobody has read/);
});

test("a crate with no text fails the build", () => {
  const dir = mkdtempSync(join(tmpdir(), "cg-linux-notices-"));
  try {
    writeFileSync(join(dir, "Cargo.toml"), "");
    const texts = join(REPO, ".github", "scripts", "licence-texts");
    assert.throws(() => crateTexts({ name: "bare", version: "1.0.0", license: "Zlib" }, dir, texts), /^Error: bare 1\.0\.0 carries no licence or notice file/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the package's copyright names every crate of the licence check's list for this target, with its texts", { skip: !NOTICES && process.env.CG_REQUIRE_PACKAGE !== "1" && "no package (CG_TEST_NOTICES)" }, () => {
  const text = readFileSync(NOTICES ?? assert.fail("CG_REQUIRE_PACKAGE=1 and no CG_TEST_NOTICES"), "utf8");
  const metadata = JSON.parse(
    execFileSync("cargo", ["metadata", "--locked", "--format-version", "1", "--manifest-path", join(REPO, "Cargo.toml"), "--filter-platform", LINUX_TARGET], { cwd: REPO, encoding: "utf8", maxBuffer: 256 * 1024 * 1024 }),
  );
  const crates = cargoPackages(metadata, LINUX_ROOTS);
  assert.ok(crates.length > 100, `${crates.length} crates`);
  assert.match(text, new RegExp(`^${crates.length} crates, each with its declared licence`, "m"));
  for (const c of crates) {
    const line = text.split("\n").find((l) => l.startsWith(`${c.name} ${c.version} (${c.licence}): `));
    assert.ok(line, `${c.name} ${c.version}`);
    const dir = dirname(metadata.packages.find((p) => p.name === c.name && p.version === c.version).manifest_path);
    const files = crateNoticeFiles(dir);
    assert.ok(files.length > 0, `${c.name} ${c.version} has a file of its licence`);
    for (const name of files) {
      assert.ok(line.includes(`${name} [T`), `${c.name}'s ${name}: ${line}`);
      assert.ok(text.includes(normalizedText(readFileSync(join(dir, name)), name).replace(/\n+$/, "")), `${c.name} ${c.version}'s ${name} is in the file`);
    }
  }
  for (const name of readdirSync(RECIPES).filter((n) => n !== "README.md")) {
    assert.ok(text.includes(readFileSync(join(RECIPES, name), "utf8").replace(/\n+$/, "")), name);
  }
  for (const name of ["LICENSE", "NOTICE"]) assert.ok(text.includes(readFileSync(join(REPO, name), "utf8").replaceAll("\r\n", "\n").replace(/\n+$/, "")), name);
  for (const words of ["GCC RUNTIME LIBRARY EXCEPTION", "COPYRIGHT-library.html reads:"]) assert.ok(text.includes(words), words);
});
