#!/usr/bin/env node
// SPEC-043 §Operational §10, point 6: the third-party notices of the agent for Linux, which its
// package installs as /usr/share/doc/cyberguard-agent/copyright and the release publishes as
// cyberguard-agent-X.Y.Z-amd64-third-party-notices.txt. They hold CyberGuard's own licence and
// notice, those of each crate that cg-agent takes for this target (the licence check's set,
// check-licences.mjs), and those of what the Rust toolchain links into a static executable: its
// standard library, musl, LLVM's libunwind and GCC's start files. They are written as the Windows
// notices are, by the same code (windows-notices.mjs, SPEC-029).
//
//   node .github/scripts/linux-notices.mjs --out <file>
//
// The recipe runs it with the toolchain that built the executable (deploy/linux/recipe). The same
// tree writes the same bytes. It fails, writing nothing, on what the Windows notices fail on, a crate
// with no text among them; and on a toolchain that puts in something that no text here is of.
import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, realpathSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { LINUX_ROOTS, LINUX_TARGET } from "./check-licences.mjs";
import { gatherCrates, gatherOwn, gatherRust, normalizedText, NoticesWriter } from "./windows-notices.mjs";

const REPO = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const NUL = String.fromCharCode(0);

/**
 * What the toolchain has for a static executable beside its own libraries
 * (lib/rustlib/<target>/lib/self-contained), by whose it is.
 */
export const SELF_CONTAINED = Object.freeze({
  musl: ["Scrt1.o", "crt1.o", "crti.o", "crtn.o", "libc.a", "rcrt1.o"],
  llvm: ["libunwind.a"],
  gcc: ["crtbegin.o", "crtbeginS.o", "crtend.o", "crtendS.o"],
});

/** The names of `files` that SELF_CONTAINED does not have. */
export function unknownFiles(files) {
  const known = new Set(Object.values(SELF_CONTAINED).flat());
  return files.filter((name) => !known.has(name));
}

/** The version that musl's library says it is (its `__libc_version`), when it says one. */
export function muslVersion(library) {
  const said = new Set(library.toString("latin1").match(new RegExp(`(?<=${NUL})1\\.\\d+\\.\\d+(?=${NUL})`, "g")) ?? []);
  if (said.size !== 1) throw new Error(`the toolchain's libc.a says ${said.size} versions of musl: ${[...said].join(", ")}`);
  return [...said][0];
}

/** The text of `name` in `folder`, which is there for the one version that was read. */
export function textOf(folder, name, version) {
  const path = join(folder, `${name}-${version}.txt`);
  if (!existsSync(path)) throw new Error(`the toolchain carries ${name} ${version}, whose licence nobody has read: deploy/linux/recipe/notices/ has no ${name}-${version}.txt`);
  return normalizedText(readFileSync(path), `${name}-${version}.txt`);
}

/**
 * The file, from its inputs: CyberGuard's `licence` and `notice`; `crates` and `rust` as
 * windowsNotices takes them; `musl` and `libunwind`, { version, text }.
 */
export function linuxNotices({ licence, notice, crates, rust, musl, libunwind }) {
  const out = new NoticesWriter();
  out.write(
    "The CyberGuard agent for Linux: its licence, and the third-party notices of its executable",
    "",
    "cg-agent is one executable with its libraries inside. This file names the third-party software that",
    "it carries, with the texts of their licences and notices. A text carried by more than one component",
    "is given once, as [Tn], and referred to by that name.",
  );
  out.cyberguard({ licence, notice });
  out.crates("2. Rust crates in cg-agent", crates);
  out.rust("3. The Rust standard library", `cg-agent is built with Rust ${rust.version}, whose standard library it carries. The toolchain's`, rust);
  const text = (name) => {
    const found = rust.licences.find((l) => l.name === name);
    if (!found) throw new Error(`the toolchain carries no licenses/${name}`);
    return `${name} ${out.refer(found.text)}`;
  };
  out.section("4. The C library and the start of the executable");
  out.write(
    "The same toolchain puts in these, which are not of the Rust project:",
    "",
    `musl ${musl.version}, the C library and its start files (MIT): COPYRIGHT ${out.refer(musl.text)}`,
    `LLVM ${libunwind.version}'s libunwind (Apache-2.0 WITH LLVM-exception): LICENSE.TXT ${out.refer(libunwind.text)}`,
    `GCC's crtbegin and crtend (GPL-3.0-or-later WITH GCC-exception-3.1): ${text("GPL-3.0-or-later.txt")}, ${text("GCC-exception-3.1.txt")}`,
    "",
    "GCC's exception lets a program that carries those two be distributed under terms of its own.",
  );
  out.give();
  out.write("");
  return out.text();
}

/** The file's inputs, read from the repository and the toolchain that builds the executable. */
export function gatherInputs(repo = REPO) {
  const rust = gatherRust(repo);
  const folder = join(repo, "deploy", "linux", "recipe", "notices");
  const own = join(rust.sysroot, "lib", "rustlib", LINUX_TARGET, "lib", "self-contained");
  const unknown = unknownFiles(readdirSync(own));
  if (unknown.length > 0) throw new Error(`the toolchain puts in something whose licence nobody has read: ${unknown.join(", ")}`);
  const musl = muslVersion(readFileSync(join(own, "libc.a")));
  const said = execFileSync("rustc", ["--version", "--verbose"], { cwd: repo, encoding: "utf8" });
  const llvm = /^LLVM version: (\S+)$/m.exec(said)?.[1];
  return {
    ...gatherOwn(repo),
    crates: gatherCrates(LINUX_TARGET, LINUX_ROOTS, repo),
    rust,
    musl: { version: musl, text: textOf(folder, "musl", musl) },
    libunwind: { version: llvm, text: textOf(folder, "libunwind", llvm) },
  };
}

// Run as a command, by whatever path: the loader resolves links in its own URL.
if (process.argv[1] && fileURLToPath(import.meta.url) === realpathSync(resolve(process.argv[1]))) {
  const [flag, out, ...more] = process.argv.slice(2);
  if (flag !== "--out" || !out || more.length > 0) {
    process.stderr.write("usage: linux-notices.mjs --out <file>\n");
    process.exit(2);
  }
  try {
    writeFileSync(out, linuxNotices(gatherInputs()), "utf8");
    process.stdout.write(`linux notices: ${out}, ${statSync(out).size} bytes\n`);
  } catch (e) {
    process.stderr.write(`linux notices refused: ${e instanceof Error ? e.message : String(e)}\n`);
    process.exit(1);
  }
}
