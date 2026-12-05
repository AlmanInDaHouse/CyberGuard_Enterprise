// SPEC-029 §Data contracts §1 and §2, notices_ac_001 and notices_ac_003 (debt #130): the Windows
// notices, THIRD-PARTY-NOTICES.txt, written by .github/scripts/windows-notices.mjs. Its pure parts
// are run on synthetic crates and texts: a crate without a file, identical texts merged, a text that
// is not UTF-8, a deterministic output. The file of the real tree is written from cargo's metadata,
// the toolchain and the pinned packages in the default nuget folder, and skips when those packages
// are not restored there, unless CG_REQUIRE_RELEASE_FILES=1, when it fails.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { cargoPackages } from "../../../.github/scripts/check-licences.mjs";
import { BURN_ENTRY, defaultPackagesFolder, readPinnedPackage, readVersionInfo } from "../../../.github/scripts/release-windows.mjs";
import {
  ENGINE_FIELDS,
  REPOSITORY,
  copyrightParts,
  crateNoticeFiles,
  crateTexts,
  eulaText,
  gatherInputs,
  htmlText,
  licenceIds,
  noticesAssetName,
  normalizedText,
  windowsNotices,
} from "../../../.github/scripts/windows-notices.mjs";

const REPO = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const REQUIRE = process.env.CG_REQUIRE_RELEASE_FILES === "1";
const NL = String.fromCharCode(10);
const CR = String.fromCharCode(13);
const BOM = new RegExp(`^${String.fromCharCode(0xfeff)}`);

function withTemp(fn) {
  const dir = mkdtempSync(join(tmpdir(), "cg-notices-test-"));
  try {
    return fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const MIT = "MIT License\n\nPermission is hereby granted, free of charge.\n";
const APACHE = "Apache License\nVersion 2.0, January 2004\n";

/** The inputs of a file made for the test. */
function inputs(change = {}) {
  return {
    version: "1.2.3",
    licence: "CyberGuard's licence\n",
    notice: "CyberGuard's notice\n",
    crates: [
      { name: "zeta", version: "1.0.0", licence: "MIT", files: [{ name: "LICENSE", text: MIT }] },
      { name: "alpha", version: "0.10.0", licence: "MIT OR Apache-2.0", files: [{ name: "LICENSE-APACHE", text: APACHE }, { name: "LICENSE-MIT", text: MIT }] },
      { name: "alpha", version: "0.9.1", licence: "MIT", files: [{ name: "LICENSE", text: MIT }] },
    ],
    rust: {
      version: "1.93.0",
      copyright: [{ prose: "Copyright notices for The Rust Standard Library" }, { text: MIT }, { prose: "Out-of-tree dependencies" }, { text: "a dependency's licence\n" }],
      licences: [{ name: "Apache-2.0.txt", text: APACHE }, { name: "MIT.txt", text: MIT }],
    },
    wix: {
      release: "7.0.1",
      commit: "642f1a0f7c857ffa4fc9fa3f9d1433aab895dd29",
      licence: "Copyright (c) .NET Foundation and contributors.\n\nMicrosoft Reciprocal License (MS-RL)\n",
      eula: "End User License Agreement\n",
      engine: { CompanyName: "WiX Toolset", ProductName: "WiX Toolset", FileDescription: "Native component of WixToolset.Burn", LegalCopyright: "Copyright (c) .NET Foundation and contributors. All rights reserved." },
      archive: "wix-7.0.1-source.tar.gz",
    },
    ...change,
  };
}

const count = (haystack, needle) => haystack.split(needle).length - 1;

test("the file holds its five sections in order, the crates sorted by name and version", () => {
  const text = windowsNotices(inputs());
  assert.ok(text.startsWith("CyberGuard 1.2.3: third-party notices for the Windows binaries\n"), text.slice(0, 80));
  const at = ["1. CyberGuard", "2. Rust crates", "3. The Rust standard library", "4. The C runtime", "5. WiX Toolset"].map((h) => text.indexOf(h));
  assert.ok(at.every((i) => i > 0), JSON.stringify(at));
  assert.deepEqual([...at].sort((a, b) => a - b), at, "in this order");
  assert.ok(text.indexOf("CyberGuard's licence") < at[1] && text.indexOf("CyberGuard's notice") < at[1], "CyberGuard's LICENSE and NOTICE first");
  const lines = text.split(NL).filter((l) => /^(alpha|zeta) /.test(l));
  assert.deepEqual(
    lines.map((l) => l.split(" (")[0]),
    ["alpha 0.9.1", "alpha 0.10.0", "zeta 1.0.0"],
  );
  assert.match(text, /^3 crates, each with its declared licence/m);
  assert.match(text, /^alpha 0\.10\.0 \(MIT OR Apache-2\.0\): LICENSE-APACHE \[T\d+\], LICENSE-MIT \[T\d+\]$/m);
  assert.match(text, /Microsoft's Visual C\+\+ runtime statically/);
  assert.match(text, /Microsoft Visual Studio licence for distributable code/);
  assert.equal(noticesAssetName("1.2.3"), "cyberguard-agent-1.2.3-x64-third-party-notices.txt");
  assert.ok(text.includes(noticesAssetName("1.2.3")));
});

test("each text is given once and referred to wherever it is carried", () => {
  const text = windowsNotices(inputs());
  // MIT's text is carried by two crates, the standard library's list and the toolchain's licences.
  assert.equal(count(text, "Permission is hereby granted, free of charge."), 1);
  assert.equal(count(text, "Version 2.0, January 2004"), 1);
  const mit = /^alpha 0\.9\.1 \(MIT\): LICENSE \[(T\d+)\]$/m.exec(text)?.[1];
  assert.ok(mit);
  assert.match(text, new RegExp(`^zeta 1\\.0\\.0 \\(MIT\\): LICENSE \\[${mit}\\]$`, "m"));
  assert.match(text, new RegExp(`^MIT\\.txt \\[${mit}\\]$`, "m"));
  assert.equal(count(text, `---------- [${mit}] ----------`), 1);
  // A text first carried by the standard library is given in its section.
  const dependency = text.indexOf("a dependency's licence");
  assert.ok(dependency > text.indexOf("3. The Rust standard library") && dependency < text.indexOf("4. The C runtime"));
});

test("two writes of the same inputs give the same bytes, with LF line endings", () => {
  const a = windowsNotices(inputs());
  assert.equal(windowsNotices(inputs()), a);
  assert.ok(!a.includes(CR));
  // The crates' order in the input does not change the file.
  assert.equal(windowsNotices(inputs({ crates: [...inputs().crates].reverse() })), a);
});

// notices_ac_003: MS-RL's text, WiX's LICENSE.TXT, OSMFEULA.txt, the engine's four fields and the archive's name.
test("WiX's section names its release, the archive, the engine's fields, LICENSE.TXT and the OSMF EULA", () => {
  const text = windowsNotices(inputs());
  const wix = text.slice(text.indexOf("5. WiX Toolset"));
  assert.match(wix, /WiX Toolset 7\.0\.1, commit\n642f1a0f7c857ffa4fc9fa3f9d1433aab895dd29/);
  assert.match(wix, /distributed under the Microsoft Reciprocal License\n\(MS-RL\)/);
  assert.ok(wix.includes("wix-7.0.1-source.tar.gz"));
  assert.ok(wix.includes(`${REPOSITORY}/releases/tag/v1.2.3`));
  assert.ok(wix.includes("cyberguard-1.2.3/"));
  for (const k of ENGINE_FIELDS) assert.ok(wix.includes(`  ${k}: ${inputs().wix.engine[k]}`), k);
  assert.ok(wix.includes("Microsoft Reciprocal License (MS-RL)"));
  assert.ok(wix.includes("End User License Agreement"));
  assert.ok(wix.indexOf("WiX's LICENSE.TXT") < wix.indexOf("OSMFEULA.txt"));
});

test("a text is read as UTF-8 with LF line endings, and one that is not UTF-8 is refused", () => {
  assert.equal(normalizedText(Buffer.from(`a${CR}${NL}b${CR}c${NL}`), "t"), `a${NL}b${NL}c${NL}`);
  assert.equal(normalizedText(Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from("x")]), "t"), "x");
  assert.equal(normalizedText(Buffer.from([0x63, 0x61, 0x66, 0xc3, 0xa9]), "t"), "caf" + String.fromCodePoint(0xe9));
  assert.throws(() => normalizedText(Buffer.from([0x63, 0xe9, 0x0a]), "crate 1.0.0's LICENSE"), /^Error: crate 1\.0\.0's LICENSE is not valid UTF-8$/);
});

test("a crate's licence and notice files are its LICENSE, LICENCE, COPYING, NOTICE and COPYRIGHT files", () =>
  withTemp((dir) => {
    for (const name of ["LICENSE-MIT", "license.txt", "LICENCE", "COPYING", "NOTICE", "COPYRIGHT.md", "README.md", "Cargo.toml", "UNLICENSE"]) writeFileSync(join(dir, name), "x\n");
    mkdirSync(join(dir, "LICENSES"));
    assert.deepEqual(crateNoticeFiles(dir), ["COPYING", "COPYRIGHT.md", "LICENCE", "LICENSE-MIT", "NOTICE", "license.txt"]);
  }));

// notices_ac_001: a crate with neither a licence file nor a known standard text fails the build.
test("a crate with no file takes its declared licence's standard text, and fails without one", () =>
  withTemp((dir) => {
    const texts = join(dir, "licence-texts");
    mkdirSync(texts);
    writeFileSync(join(texts, "MIT.txt"), MIT);
    const crate = join(dir, "crate");
    mkdirSync(crate);
    assert.deepEqual(crateTexts({ name: "bare", version: "1.0.0", license: "MIT" }, crate, texts), [{ name: "the standard text of MIT", text: MIT }]);
    assert.throws(() => crateTexts({ name: "bare", version: "1.0.0", license: "MIT OR Apache-2.0" }, crate, texts), /^Error: bare 1\.0\.0 carries no licence or notice file, and \.github\/scripts\/licence-texts\/ has no standard text for Apache-2\.0$/);
    assert.throws(() => crateTexts({ name: "bare", version: "1.0.0", license: null }, crate, texts), /bare 1\.0\.0 carries no licence or notice file/);
    writeFileSync(join(crate, "LICENSE"), `MIT${CR}${NL}`);
    assert.deepEqual(crateTexts({ name: "filed", version: "1.0.0", license: "MIT OR Apache-2.0" }, crate, texts), [{ name: "LICENSE", text: `MIT${NL}` }]);
  }));

test("an SPDX expression's licences are read, its exceptions aside", () => {
  assert.deepEqual(licenceIds("MIT OR Apache-2.0"), ["MIT", "Apache-2.0"]);
  assert.deepEqual(licenceIds("(MIT OR Apache-2.0) AND Unicode-3.0"), ["MIT", "Apache-2.0", "Unicode-3.0"]);
  assert.deepEqual(licenceIds("Apache-2.0 WITH LLVM-exception OR MIT"), ["Apache-2.0", "MIT"]);
  assert.deepEqual(licenceIds("MIT/Apache-2.0"), ["MIT", "Apache-2.0"]);
  assert.deepEqual(licenceIds(undefined), []);
});

test("the toolchain's COPYRIGHT-library.html is read as its prose and its <pre> texts", () => {
  // A <pre> text keeps its lines and blank lines as they are; only its ends are trimmed.
  const pre = `${NL}MIT &amp; more${NL}${NL}${NL}${NL}  indented   ${NL}`;
  const html = `<h1>Copyright notices</h1>${CR}${NL}<p>A &amp; B &lt;c&gt; &#39;d&#39;</p>${NL}<pre>${pre}</pre>${NL}${NL}${NL}<p>after</p><pre class="x">second</pre>`;
  assert.deepEqual(copyrightParts(html), [
    { prose: `Copyright notices${NL}A & B <c> 'd'` },
    { text: `MIT & more${NL}${NL}${NL}${NL}  indented` },
    { prose: "after" },
    { text: "second" },
    { prose: "" },
  ]);
  assert.equal(htmlText(`a${NL}${NL}${NL}${NL}b   ${NL}`), `a${NL}${NL}b`);
});

test("the OSMF EULA is the one text every pinned package carries", () => {
  const pkg = (text) => ({ read: (name) => (name === "OSMFEULA.txt" ? Buffer.from(text, "latin1") : assert.fail(name)) });
  assert.equal(eulaText([pkg(`EULA${CR}${NL}`), pkg(`EULA${CR}${NL}`)]), `EULA${NL}`);
  assert.throws(() => eulaText([pkg("EULA\n"), pkg("EULA 2\n")]), /carry 2 different OSMFEULA\.txt/);
});

// --- The file of the real tree -----------------------------------------------------------

const PINS = JSON.parse(readFileSync(join(REPO, "deploy", "windows", "pins", "pins.json"), "utf8"));
const folder = defaultPackagesFolder();
const missing = PINS.packages.map((p) => p.id).filter((id) => {
  const lower = id.toLowerCase();
  return !existsSync(join(folder, lower, PINS.wixRelease, `${lower}.${PINS.wixRelease}.nupkg`));
});
const skip = missing.length > 0 && !REQUIRE ? `${missing.join(", ")} not restored in ${folder}` : false;

test("the tree's file names every crate of the licence check's set, the standard library's and WiX's texts, under 1 MB", { skip }, () => {
  assert.deepEqual(missing, [], `CG_REQUIRE_RELEASE_FILES=1 and ${missing.join(", ")} not restored in ${folder}`);
  const given = gatherInputs({ version: "1.2.3" });
  const text = windowsNotices(given);
  assert.ok(Buffer.byteLength(text) < 1024 * 1024, `${Buffer.byteLength(text)} bytes`);
  assert.ok(!text.includes(CR));
  // Every crate the licence check reads (check-licences.mjs), with each of its files.
  const metadata = JSON.parse(
    execFileSync("cargo", ["metadata", "--locked", "--format-version", "1", "--manifest-path", join(REPO, "Cargo.toml"), "--filter-platform", "x86_64-pc-windows-msvc"], {
      cwd: REPO,
      encoding: "utf8",
      maxBuffer: 256 * 1024 * 1024,
    }),
  );
  const crates = cargoPackages(metadata);
  assert.equal(given.crates.length, crates.length);
  for (const c of crates) {
    assert.match(text, new RegExp(`^${c.name.replaceAll(".", "\\.")} ${c.version.replaceAll(".", "\\.").replaceAll("+", "\\+")} \\(`, "m"), `${c.name} ${c.version}`);
    // Each of its licence and notice files, read here from its package directory, is in the file.
    const dir = dirname(metadata.packages.find((p) => p.name === c.name && p.version === c.version).manifest_path);
    const files = readdirSync(dir).filter((f) => /^(LICEN[CS]E|COPYING|NOTICE|COPYRIGHT)/i.test(f) && statSync(join(dir, f)).isFile());
    assert.ok(files.length > 0, `${c.name} ${c.version} carries a licence or notice file`);
    for (const f of files) {
      const own = readFileSync(join(dir, f), "utf8").replace(BOM, "").replaceAll(`${CR}${NL}`, NL).replaceAll(CR, NL).replace(/\n+$/, "");
      assert.ok(text.includes(own), `${c.name} ${c.version}'s ${f} is in the file`);
    }
  }
  // notices_ac_003: OSMFEULA.txt as the pinned packages carry it, its line endings LF (§1).
  const eula = readPinnedPackage("wix", folder).read("OSMFEULA.txt").toString("utf8").replaceAll(`${CR}${NL}`, NL);
  assert.ok(text.includes(eula.replace(/\n+$/, "")));
  const licence = readFileSync(join(REPO, "deploy", "windows", "bundle", "theme", "LICENSE.TXT"), "utf8").replaceAll(`${CR}${NL}`, NL);
  assert.ok(text.includes(licence.replace(/\n+$/, "")), "WiX's LICENSE.TXT, MS-RL's text");
  const burn = readVersionInfo(readPinnedPackage("wix", folder).read(BURN_ENTRY));
  for (const k of ENGINE_FIELDS) assert.ok(text.includes(`  ${k}: ${burn.strings[k]}`), k);
  assert.ok(text.includes(`wix-${PINS.wixRelease}-source.tar.gz`));
  assert.ok(text.includes("COPYRIGHT-library.html reads:"));
  // notices_ac_001: two writes of the same tree give the same bytes.
  const digest = (t) => createHash("sha256").update(t).digest("hex");
  assert.equal(digest(windowsNotices(gatherInputs({ version: "1.2.3" }))), digest(text));
});
