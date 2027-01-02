// SPEC-043 §Operational §10, points 4 and 5: the package for Linux in the release and in its dry run.
// What release.yml and package-ci.yml say of it is read from their text; the release's eleven assets
// and its order are deploy/windows/test/release-workflow.test.mjs's. The release's check,
// deploy/linux/package/check.sh, passes the package that the dry run built (CG_TEST_RELEASE, with
// CG_TEST_RELEASE_VERSION) and refuses each thing that is not it. Without those it skips, unless
// CG_REQUIRE_PACKAGE=1.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { appendFileSync, chmodSync, cpSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { parseYaml } from "../../../.github/ci/ci-verdict.mjs";

const REPO = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const workflow = (name) => parseYaml(readFileSync(join(REPO, ".github", "workflows", name), "utf8"));
const steps = (job) => job.steps.map((s) => s.run ?? s.uses);
const BUILD = "docker build -f deploy/linux/recipe/Dockerfile --target package --output";

test("the release builds the package by the recipe, checks it, and then attests and keeps it", () => {
  const job = workflow("release.yml").jobs["agent-linux"];
  const [checkout, build, attest, keep] = steps(job);
  assert.match(checkout, /^actions\/checkout@/);
  assert.ok(build.includes(`${BUILD} assets`), build);
  assert.ok(build.includes('--build-arg CG_RELEASE_VERSION="$V"') && build.includes("--build-arg SOURCE_DATE_EPOCH="), build);
  assert.ok(build.indexOf('sh deploy/linux/package/check.sh assets "$V"') > build.indexOf(BUILD), "it is checked once it is built");
  // The step that runs what others wrote cannot ask for the token that attests.
  assert.deepEqual(job.steps[1].env, { ACTIONS_ID_TOKEN_REQUEST_URL: "", ACTIONS_ID_TOKEN_REQUEST_TOKEN: "" });
  assert.match(attest, /^actions\/attest-build-provenance@/);
  assert.equal(job.steps[2].with["subject-path"], "assets/*");
  assert.match(keep, /^actions\/upload-artifact@/);
});

test("package-ci builds it by the same recipe and installs it on both systems, on a change to it and every week", () => {
  const { on, jobs } = workflow("package-ci.yml");
  for (const event of ["push", "pull_request"]) {
    for (const path of ["deploy/linux/**", "agent/**"]) assert.ok(on[event].paths.includes(path), `${event}: ${path}`);
  }
  const build = steps(jobs["linux-package"]).join("\n");
  assert.ok(build.includes(`${BUILD} commit`) && build.includes(`${BUILD} release`), build);
  const machine = jobs["linux-machine"];
  assert.equal(machine["runs-on"], "${{ matrix.system }}");
  assert.deepEqual(machine.strategy.matrix.system, ["ubuntu-24.04", "ubuntu-26.04"]);
  const run = steps(machine).at(-1);
  assert.match(run, /--features machine-tests --no-fail-fast --test linux_ac_011_machine --test linux_ac_012_package -- --test-threads=1 /);

  // Each week too, with no job that a schedule leaves out.
  assert.equal(on.schedule.length, 1);
  for (const name of ["linux-package", "linux-machine"]) assert.equal(jobs[name].if, undefined, name);
});

const FOLDER = process.env.CG_TEST_RELEASE;
const VERSION = process.env.CG_TEST_RELEASE_VERSION;

test("the release's check takes the package that the recipe made, and nothing else", { skip: !FOLDER && process.env.CG_REQUIRE_PACKAGE !== "1" && "no package (CG_TEST_RELEASE)" }, () => {
  assert.ok(FOLDER && VERSION, "CG_REQUIRE_PACKAGE=1 and no CG_TEST_RELEASE");
  const deb = `cyberguard-agent_${VERSION}_amd64.deb`;
  const notices = `cyberguard-agent-${VERSION}-amd64-third-party-notices.txt`;
  /** The check's end, over a copy of the folder that `change` has been at. */
  const checked = (change, version = VERSION) => {
    const dir = mkdtempSync(join(tmpdir(), "cg-check-"));
    try {
      const assets = join(dir, "assets");
      cpSync(FOLDER, assets, { recursive: true });
      change(assets, dir);
      const r = spawnSync("sh", [join(REPO, "deploy", "linux", "package", "check.sh"), assets, version], { encoding: "utf8" });
      return { status: r.status, said: `${r.stdout}${r.stderr}`.trim() };
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };
  /** The package again, once `change` has been at its files. */
  const again = (change) => (assets, dir) => {
    const root = join(dir, "root");
    const tool = (...args) => assert.equal(spawnSync("dpkg-deb", args).status, 0, args[0]);
    tool("--raw-extract", join(assets, deb), root);
    change(root);
    tool("--root-owner-group", "--build", root, join(assets, deb));
  };
  const edit = (path, from, to) => (root) => {
    const text = readFileSync(join(root, path), "utf8");
    assert.ok(text.includes(from), from);
    writeFileSync(join(root, path), text.replace(from, to));
  };

  assert.deepEqual(checked(() => {}), { status: 0, said: `${deb} and its notices: checked` });
  assert.equal(checked(again(() => {})).status, 0, "one that is put together again is the same");
  for (const [what, change, why] of [
    ["one file more", (assets) => writeFileSync(join(assets, "SHA256SUMS"), ""), /the directory has SHA256SUMS /],
    ["no notices", (assets) => rmSync(join(assets, notices)), /the directory has cyberguard-agent_\S+\.deb$/m],
    ["the package under another name", (assets) => renameSync(join(assets, deb), join(assets, "agent.deb")), /the directory has /],
    ["other notices", (assets) => appendFileSync(join(assets, notices), "more\n"), /the notices are not the package's copyright/],
    ["another version inside", again(edit("DEBIAN/control", `Version: ${VERSION}`, "Version: 9.9.9")), /the package's Version is 9\.9\.9/],
    ["a package more that it needs", again(edit("DEBIAN/control", "systemd (>= 255.4)", "systemd (>= 255.4), curl")), /the package's Depends is systemd \(>= 255\.4\), curl/],
    ["a journalctl that skips a line", again(edit("DEBIAN/control", "systemd (>= 255.4)", "systemd (>= 255)")), /the package's Depends is systemd \(>= 255\)$/m],
    ["another executable", again((root) => { writeFileSync(join(root, "usr", "bin", "cg-agent"), "#!/bin/sh\necho cg-agent 0.1.0-dev\n"); chmodSync(join(root, "usr", "bin", "cg-agent"), 0o755); }), /the executable says that it is cg-agent 0\.1\.0-dev/],
    ["a file that it does not have", again((root) => { mkdirSync(join(root, "etc", "cron.d"), { recursive: true }); writeFileSync(join(root, "etc", "cron.d", "more"), ""); }), /the package has .*etc\/cron\.d\/more/],
    ["a script more", again((root) => { writeFileSync(join(root, "DEBIAN", "preinst"), "#!/bin/sh\n"); chmodSync(join(root, "DEBIAN", "preinst"), 0o755); }), /the package has .*DEBIAN\/preinst/],
    ["no unit", again((root) => rmSync(join(root, "usr", "lib", "systemd"), { recursive: true })), /the package has /],
  ]) {
    const { status, said } = checked(change);
    assert.equal(status, 1, `${what}: ${said}`);
    assert.match(said, why, what);
  }
  assert.equal(checked(() => {}, "9.9.9").status, 1, "another version");
});
