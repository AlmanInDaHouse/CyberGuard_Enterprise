// SPEC-043 §Operational §8: what puts the package together, deploy/linux/package/build.sh. Its
// version by what it is built from, and that it puts nothing together without that; and that the same
// inputs give the same bytes. It runs the script over a text in the executable's place, so it needs
// dpkg-deb, and skips where there is none, unless CG_REQUIRE_PACKAGE=1. What the package does when it
// is installed is agent/cg-agent/tests/linux_ac_012_package.rs's.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const PACKAGE = join(dirname(fileURLToPath(import.meta.url)), "..", "package");
const has = spawnSync("dpkg-deb", ["--version"]).status === 0;
const skip = !has && process.env.CG_REQUIRE_PACKAGE !== "1" && "no dpkg-deb";

const SHA = "0123456789abcdef0123456789abcdef01234567";
// 2027-01-02T09:30:11Z.
const DATE = "1798882211";

/** Run the script with `env` in a folder of its own, and give what it left and said. */
function build(env, when = new Date()) {
  const dir = mkdtempSync(join(tmpdir(), "cg-build-"));
  try {
    for (const name of ["cg-agent", "copyright"]) {
      writeFileSync(join(dir, name), `what stands for ${name}\n`);
      utimesSync(join(dir, name), when, when);
    }
    const out = join(dir, "out");
    mkdirSync(out);
    const { PATH } = process.env;
    const r = spawnSync("sh", [join(PACKAGE, "build.sh"), join(dir, "cg-agent"), join(dir, "copyright"), out], { encoding: "utf8", env: { PATH, ...env } });
    const files = Object.fromEntries(readdirSync(out).map((name) => [name, createHash("sha256").update(readFileSync(join(out, name))).digest("hex")]));
    const deb = Object.keys(files).find((name) => name.endsWith(".deb"));
    const said = deb ? spawnSync("dpkg-deb", ["--contents", join(out, deb)], { encoding: "utf8" }).stdout : "";
    return { status: r.status, err: r.stderr, files, contents: said };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("a release's version is its X.Y.Z, and a commit's its date and its whole SHA, older than any later one", { skip }, () => {
  const names = (version) => [`cyberguard-agent-${version}-amd64-third-party-notices.txt`, `cyberguard-agent_${version}_amd64.deb`];
  const release = build({ SOURCE_DATE_EPOCH: DATE, CG_RELEASE_VERSION: "1.2.3" });
  assert.equal(release.status, 0, release.err);
  assert.deepEqual(Object.keys(release.files).sort(), names("1.2.3"));
  const commit = build({ SOURCE_DATE_EPOCH: DATE, CG_COMMIT: SHA });
  assert.equal(commit.status, 0, commit.err);
  const version = `0.0.0~20270102093011.${SHA}`;
  assert.deepEqual(Object.keys(commit.files).sort(), names(version));
  // The next second's, whatever its SHA; and the first of all releases.
  for (const later of [`0.0.0~20270102093012.${"0".repeat(40)}`, "0.0.0", "0.0.1"]) {
    assert.equal(spawnSync("dpkg", ["--compare-versions", version, "lt", later]).status, 0, later);
  }
});

test("without what it is built from it puts nothing together", { skip }, () => {
  for (const [what, env, why] of [
    ["no date", { CG_COMMIT: SHA }, /SOURCE_DATE_EPOCH is not the commit's date in seconds/],
    ["a date of another form", { CG_COMMIT: SHA, SOURCE_DATE_EPOCH: "2027-01-02" }, /SOURCE_DATE_EPOCH is not/],
    ["neither", { SOURCE_DATE_EPOCH: DATE }, /neither a CG_RELEASE_VERSION nor the whole SHA/],
    ["half a SHA", { SOURCE_DATE_EPOCH: DATE, CG_COMMIT: SHA.slice(0, 12) }, /nor the whole SHA/],
    ["both", { SOURCE_DATE_EPOCH: DATE, CG_COMMIT: SHA, CG_RELEASE_VERSION: "1.2.3" }, /are both set/],
    ["a tag", { SOURCE_DATE_EPOCH: DATE, CG_RELEASE_VERSION: "v1.2.3" }, /CG_RELEASE_VERSION is not X\.Y\.Z/],
    ["a line more", { SOURCE_DATE_EPOCH: DATE, CG_RELEASE_VERSION: "1.2.3\nDepends: other" }, /CG_RELEASE_VERSION is not X\.Y\.Z/],
  ]) {
    const r = build(env);
    assert.equal(r.status, 1, `${what}: ${r.err}`);
    assert.match(r.err, why, what);
    assert.deepEqual(r.files, {}, what);
  }
});

test("the same inputs give the same bytes, and everything in it is root's and of the commit's date", { skip }, () => {
  const env = { SOURCE_DATE_EPOCH: DATE, CG_COMMIT: SHA };
  const one = build(env, new Date("2020-01-01"));
  const two = build({ ...env, TZ: "Asia/Tokyo" }, new Date("2026-06-01"));
  assert.equal(one.status, 0, one.err);
  assert.deepEqual(two.files, one.files);
  const lines = one.contents.trim().split("\n");
  for (const line of lines) assert.match(line, /^\S+ root\/root +\d+ 2027-01-02 09:30 \.\//, line);
});
