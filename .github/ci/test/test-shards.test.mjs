// The shards' runner and gate (.github/ci/test-shards.mjs), against fake-libtest.mjs, a stand-in
// for a test binary run through cargo: no test runs cargo or touches the host.
import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import { SCHEMA, gate, gateProblems, judgeScenario, parseList, readManifest, run } from "../test-shards.mjs";
import { parseYaml, requiredJobs } from "../ci-verdict.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const TOOL = join(HERE, "..", "test-shards.mjs");
const FAKE = join(HERE, "fake-libtest.mjs");
const TARGET = "package_x_host";
const TESTS = ["x_a", "x_b", "x_c", "x_d", "x_e"];
const SHARDS = [["x_a", "x_d"], ["x_b", "x_e"], ["x_c"]];
const COMMAND = [process.execPath, FAKE, "--features", "host-tests", "--test", TARGET];
const ENV = { GITHUB_REPOSITORY: "o/r", GITHUB_SHA: "a".repeat(40), GITHUB_REF: "refs/pull/1/merge", GITHUB_WORKFLOW: "package-ci", GITHUB_RUN_ID: "77", GITHUB_RUN_ATTEMPT: "1", GITHUB_JOB: "bundle-shard", RUNNER_NAME: "r", RUNNER_OS: "Windows", ImageOS: "win25", ImageVersion: "1" };

const QUIET = { log: () => {}, error: () => {}, echo: () => {} };

function workdir() {
  return mkdtempSync(join(tmpdir(), "test-shards-"));
}

function manifestFile(dir, doc = { target: TARGET, basis: "test", shards: SHARDS }) {
  const f = join(dir, "manifest.json");
  writeFileSync(f, JSON.stringify(doc, null, 2));
  return f;
}

/** Runs one shard through run(), with fake-libtest configured by `fake`, quietly. */
async function runShard(dir, k, fake = {}, opts = {}) {
  const evidence = join(dir, `shard-${k}`, "evidence.json");
  mkdirSync(dirname(evidence), { recursive: true });
  const prev = process.env.FAKE_LIBTEST;
  process.env.FAKE_LIBTEST = JSON.stringify({ tests: TESTS, ...fake });
  try {
    const code = await run(
      ["--manifest", opts.manifest ?? manifestFile(dir), "--shard", String(k), "--of", String(opts.of ?? 3), "--index", String(opts.index ?? k - 1), "--evidence", evidence, "--", ...(opts.command ?? COMMAND)],
      { ...ENV, ...(opts.env ?? {}) },
      QUIET,
    );
    return { code, evidence: JSON.parse(readFileSync(evidence, "utf8")), file: evidence };
  } finally {
    if (prev === undefined) delete process.env.FAKE_LIBTEST;
    else process.env.FAKE_LIBTEST = prev;
  }
}

async function allShards(dir, fake = {}) {
  const out = [];
  for (const k of [1, 2, 3]) out.push(await runShard(dir, k, fake));
  return out;
}

function judgeGate(dir, files, over = {}) {
  return gateProblems({ manifest: readManifest(join(dir, "manifest.json")), of: 3, needs: "success", files, command: COMMAND, env: ENV, ...over }).problems;
}

function rewrite(file, change) {
  const e = JSON.parse(readFileSync(file, "utf8"));
  change(e);
  writeFileSync(file, JSON.stringify(e));
}

describe("the manifest and the list", () => {
  test("a manifest that assigns a test twice, holds an empty shard or names no target is refused", () => {
    const dir = workdir();
    assert.throws(() => readManifest(manifestFile(dir, { target: TARGET, shards: [["x_a"], ["x_a"]] })), /assigns x_a twice/);
    assert.throws(() => readManifest(manifestFile(dir, { target: TARGET, shards: [["x_a"], []] })), /shard 2 is empty/);
    assert.throws(() => readManifest(manifestFile(dir, { shards: [["x_a"]] })), /names no target/);
  });

  test("the digest does not depend on the file's line endings or on fields other than the target and shards", () => {
    const dir = workdir();
    const a = readManifest(manifestFile(dir)).digest;
    writeFileSync(join(dir, "manifest.json"), JSON.stringify({ target: TARGET, basis: "other", shards: SHARDS }, null, 2).replace(/\n/g, "\r\n"));
    assert.equal(readManifest(join(dir, "manifest.json")).digest, a);
  });

  test("the list's names are read, and a line that is not a test's, a count that disagrees or a duplicate refuse it", () => {
    assert.deepEqual(parseList("a: test\nb: test\n\n2 tests, 0 benchmarks\n"), ["a", "b"]);
    assert.deepEqual(parseList("a: test\r\nb: test\r\n"), ["a", "b"]);
    assert.throws(() => parseList("a: test\nwarning: x\n"), /not a test's/);
    assert.throws(() => parseList("a: test\n\n2 tests, 0 benchmarks\n"), /declares 2/);
    assert.throws(() => parseList("a: test\na: test\n"), /twice/);
    assert.throws(() => parseList("a: bench\n"), /not a test's/);
    assert.throws(() => parseList("\n"), /no test/);
  });

  test("a scenario's run is one pass only with exit 0, one summary of one pass among the target's tests, and its own name once", () => {
    const ok = "\nrunning 1 test\ntest x_a ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 4 filtered out; finished in 1.00s\n";
    assert.equal(judgeScenario("x_a", 0, ok, 5).status, "passed");
    assert.equal(judgeScenario("x_a", 0, ok.replace("running 1 test", "running 1 tests"), 5).status, "passed");
    assert.match(judgeScenario("x_a", 101, ok, 5).problems.join(), /exit code 101/);
    assert.match(judgeScenario("x_a", 0, ok, 6).problems.join(), /filtered out 4 tests, not 5/);
    assert.match(judgeScenario("x_b", 0, ok, 5).problems.join(), /names x_b 0 times/);
    assert.match(judgeScenario("x_a", 0, ok.replace("ok. 1 passed; 0 failed; 0 ignored", "ok. 0 passed; 0 failed; 1 ignored"), 5).problems.join(), /not one pass/);
    assert.match(judgeScenario("x_a", 0, `${ok}${ok}`, 5).problems.join(), /2 "test result" lines/);
    assert.match(judgeScenario("x_a", 0, "", 5).problems.join(), /0 "test result" lines/);
  });
});

describe("run: one shard", () => {
  test("it lists the target, checks the manifest and runs each of its scenarios alone, each passing", async () => {
    const dir = workdir();
    const { code, evidence } = await runShard(dir, 1, { noise: true });
    assert.equal(code, 0);
    assert.equal(evidence.schema, SCHEMA);
    assert.equal(evidence.complete, true);
    assert.equal(evidence.error, null);
    assert.deepEqual(evidence.inventory, TESTS);
    assert.deepEqual(evidence.assigned, ["x_a", "x_d"]);
    assert.deepEqual(evidence.results.map((r) => [r.name, r.status, r.exit]), [["x_a", "passed", 0], ["x_d", "passed", 0]]);
    assert.equal(evidence.sha, ENV.GITHUB_SHA);
    assert.equal(evidence.run_attempt, "1");
  });

  test("the custom harness's report form is read too", async () => {
    const { code, evidence } = await runShard(workdir(), 2, { harness: "custom" });
    assert.equal(code, 0);
    assert.deepEqual(evidence.results.map((r) => r.status), ["passed", "passed"]);
  });

  test("a test of the target that no shard is assigned stops every shard before it runs anything", async () => {
    const { code, evidence } = await runShard(workdir(), 1, { tests: [...TESTS, "x_new"] });
    assert.equal(code, 1);
    assert.match(evidence.error, /x_new is a test of the target that no shard is assigned/);
    assert.deepEqual(evidence.results, []);
    assert.equal(evidence.complete, false);
  });

  test("an assigned test the target does not hold stops the shard", async () => {
    const { code, evidence } = await runShard(workdir(), 1, { tests: TESTS.filter((t) => t !== "x_c") });
    assert.equal(code, 1);
    assert.match(evidence.error, /x_c is assigned but the target has no such test/);
  });

  test("a manifest with a test twice, a job count or index that is not the manifest's, or another target stop the shard", async () => {
    const dir = workdir();
    const twice = await runShard(dir, 1, {}, { manifest: manifestFile(workdir(), { target: TARGET, shards: [["x_a", "x_b"], ["x_b", "x_e"], ["x_c", "x_d"]] }) });
    assert.match(twice.evidence.error, /assigns x_b twice/);
    assert.match((await runShard(dir, 1, {}, { of: 2 })).evidence.error, /runs 2 shards and the manifest has 3/);
    assert.match((await runShard(dir, 2, {}, { index: 0 })).evidence.error, /index 0 is not shard 2's/);
    assert.match((await runShard(dir, 4, {}, { of: 3 })).evidence.error, /shard 4 is not one of 1 to 3/);
    const other = await runShard(dir, 1, {}, { command: [process.execPath, FAKE, "--test", "package_other"] });
    assert.match(other.evidence.error, /does not run --test package_x_host alone/);
    const extra = await runShard(dir, 1, {}, { command: [...COMMAND, "--", "--ignored"] });
    assert.match(extra.evidence.error, /libtest options of its own/);
    for (const option of ["--lib", "--tests", "--all-targets", "--bins"]) {
      const wider = await runShard(dir, 1, {}, { command: [...COMMAND, option] });
      assert.match(wider.evidence.error, new RegExp(`selects other targets: ${option}`), option);
    }
    const twoTests = await runShard(dir, 1, {}, { command: [...COMMAND, "--test", "package_other"] });
    assert.match(twoTests.evidence.error, /does not run --test package_x_host alone/);
  });

  test("a run without its matrix index, or any other option it needs, is a usage error", async () => {
    const evidence = join(workdir(), "e.json");
    await assert.rejects(run(["--manifest", "m.json", "--shard", "1", "--of", "3", "--evidence", evidence, "--", ...COMMAND], ENV, QUIET), /run needs --index/);
  });

  test("a list that fails or holds another line stops the shard", async () => {
    assert.match((await runShard(workdir(), 1, { listExit: 101 })).evidence.error, /the list exited 101/);
    assert.match((await runShard(workdir(), 1, { listExtra: "x_z: benchmark" })).evidence.error, /not a test's/);
  });

  test("an assertion that fails is recorded with its exit code and the shard fails, its other scenarios still run", async () => {
    const { code, evidence } = await runShard(workdir(), 1, { fail: ["x_a"] });
    assert.equal(code, 1);
    assert.equal(evidence.complete, true);
    assert.deepEqual(evidence.results.map((r) => [r.name, r.status, r.exit]), [["x_a", "failed", 101], ["x_d", "passed", 0]]);
  });

  test("a filter the binary ignores, a scenario that dies without a summary, or another test's name fail the scenario", async () => {
    const all = await runShard(workdir(), 1, { ignoreFilter: true });
    assert.equal(all.code, 1);
    assert.match(all.evidence.results[0].problems.join(), /did not run exactly one test/);
    const crash = await runShard(workdir(), 1, { crash: "x_d" });
    assert.equal(crash.code, 1);
    assert.deepEqual(crash.evidence.results.map((r) => r.status), ["passed", "failed"]);
    assert.match(crash.evidence.results[1].problems.join(), /exit code 3/);
    const wrong = await runShard(workdir(), 1, { wrongName: "x_a" });
    assert.match(wrong.evidence.results[0].problems.join(), /names x_a 0 times/);
  });
});

describe("gate: every shard of this run and attempt", () => {
  test("three complete shards of this commit, run and attempt pass the gate, each test once", async () => {
    const dir = workdir();
    const shards = await allShards(dir, { noise: true });
    assert.deepEqual(judgeGate(dir, shards.map((s) => s.file)), []);
  });

  test("the gate fails when the shards' jobs did not all succeed: failure, cancelled, skipped", async () => {
    const dir = workdir();
    const files = (await allShards(dir)).map((s) => s.file);
    for (const needs of ["failure", "cancelled", "skipped", ""]) assert.match(judgeGate(dir, files, { needs }).join(), /concluded/);
  });

  test("a shard with no record, two records of one shard, or a record of a shard outside the manifest fail the gate", async () => {
    const dir = workdir();
    const files = (await allShards(dir)).map((s) => s.file);
    assert.match(judgeGate(dir, files.slice(0, 2)).join(), /shard 3 left no record/);
    assert.match(judgeGate(dir, [...files, files[0]]).join(), /shard 1 left two records/);
    const four = join(dir, "four.json");
    writeFileSync(four, readFileSync(files[0]));
    rewrite(four, (e) => { e.shard = 4; });
    assert.match(judgeGate(dir, [...files, four]).join(), /shard 4, not one of 1 to 3/);
  });

  test("a record of another commit, run, attempt, repository or workflow fails the gate", async () => {
    for (const [key, value] of [["sha", "b".repeat(40)], ["run_id", "78"], ["run_attempt", "2"], ["repository", "o/fork"], ["workflow", "probe"]]) {
      const dir = workdir();
      const files = (await allShards(dir)).map((s) => s.file);
      rewrite(files[1], (e) => { e[key] = value; });
      assert.match(judgeGate(dir, files).join(), new RegExp(`shard 2: its ${key} is`), key);
    }
  });

  test("the gate's own identity unknown fails it", async () => {
    const dir = workdir();
    const files = (await allShards(dir)).map((s) => s.file);
    assert.match(judgeGate(dir, files, { env: { ...ENV, GITHUB_SHA: undefined } }).join(), /own sha is not known/);
  });

  test("an unfinished shard (a timeout or a cancellation midway), or one that stopped, fails the gate", async () => {
    const dir = workdir();
    const files = (await allShards(dir)).map((s) => s.file);
    rewrite(files[0], (e) => { e.complete = false; e.results = e.results.slice(0, 1); });
    assert.match(judgeGate(dir, files).join(), /shard 1: it did not finish: 1 of 2/);
    const dir2 = workdir();
    const stopped = await runShard(dir2, 1, { tests: [...TESTS, "x_new"] });
    const rest = [await runShard(dir2, 2), await runShard(dir2, 3)];
    const problems = judgeGate(dir2, [stopped.file, ...rest.map((s) => s.file)]).join();
    assert.match(problems, /shard 1: it stopped: .*x_new/);
  });

  test("a failed scenario fails the gate, by name", async () => {
    const dir = workdir();
    const files = [(await runShard(dir, 1)).file, (await runShard(dir, 2, { fail: ["x_e"] })).file, (await runShard(dir, 3)).file];
    const problems = judgeGate(dir, files).join();
    assert.match(problems, /shard 2: x_e: failed, exit 101/);
    assert.match(problems, /x_e passed 0 times across the shards, not once/);
  });

  test("another command, another manifest or another target fail the gate", async () => {
    const dir = workdir();
    const files = (await allShards(dir)).map((s) => s.file);
    rewrite(files[0], (e) => { e.command = e.command.filter((c) => c !== "host-tests" && c !== "--features"); });
    rewrite(files[1], (e) => { e.manifest_digest = "0".repeat(64); });
    rewrite(files[2], (e) => { e.target = "package_other"; });
    const problems = judgeGate(dir, files).join();
    assert.match(problems, /shard 1: it ran another command/);
    assert.match(problems, /shard 2: it ran another manifest/);
    assert.match(problems, /shard 3: its target is package_other/);
  });

  test("a test run twice, a result outside the assignment, a missing result or another order fail the gate", async () => {
    const dir = workdir();
    const files = (await allShards(dir)).map((s) => s.file);
    rewrite(files[2], (e) => { e.results.push({ ...e.results[0], name: "x_a", summary: e.results[0].summary }); });
    let problems = judgeGate(dir, files).join();
    assert.match(problems, /shard 3: it recorded \["x_c","x_a"\]/);
    assert.match(problems, /x_a passed 2 times/);
    const dir2 = workdir();
    const files2 = (await allShards(dir2)).map((s) => s.file);
    rewrite(files2[0], (e) => { e.results.reverse(); });
    rewrite(files2[1], (e) => { e.results.pop(); });
    problems = judgeGate(dir2, files2).join();
    assert.match(problems, /shard 1: it recorded \["x_d","x_a"\]/);
    assert.match(problems, /shard 2: it recorded \["x_b"\]/);
    assert.match(problems, /x_e passed 0 times/);
  });

  test("shards that listed other tests, or a summary of a run that was not alone, fail the gate", async () => {
    const dir = workdir();
    const files = (await allShards(dir)).map((s) => s.file);
    rewrite(files[1], (e) => { e.inventory = [...e.inventory, "x_f"]; });
    rewrite(files[2], (e) => { e.results[0].summary = e.results[0].summary.replace("4 filtered out", "3 filtered out"); });
    const problems = judgeGate(dir, files).join();
    assert.match(problems, /shard 2 listed other tests than shard 1/);
    assert.match(problems, /shard 3: x_c: it did not run alone/);
  });

  test("a file that is not evidence fails the gate", async () => {
    const dir = workdir();
    const files = (await allShards(dir)).map((s) => s.file);
    const junk = join(dir, "junk.json");
    writeFileSync(junk, "{");
    const other = join(dir, "other.json");
    writeFileSync(other, JSON.stringify({ schema: "something-else" }));
    const problems = judgeGate(dir, [...files, junk, other]).join();
    assert.match(problems, /junk\.json is not evidence/);
    assert.match(problems, /other\.json is not evidence of cg-test-shard\/1/);
  });

  test("the gate's command line reads a directory of downloaded artifacts and exits 1 on a problem, 0 otherwise", async () => {
    const dir = workdir();
    await allShards(dir);
    const gateArgs = (needs) => ["--manifest", join(dir, "manifest.json"), "--of", "3", "--dir", dir, "--needs", needs, "--", ...COMMAND];
    // The manifest itself sits in the directory: it is not evidence, and the gate says so.
    assert.equal(gate(gateArgs("success"), ENV, QUIET), 1);
    const clean = workdir();
    for (const k of [1, 2, 3]) {
      mkdirSync(join(clean, `shard-${k}`));
      writeFileSync(join(clean, `shard-${k}`, "evidence.json"), readFileSync(join(dir, `shard-${k}`, "evidence.json")));
    }
    const args = (needs) => ["--manifest", join(dir, "manifest.json"), "--of", "3", "--dir", clean, "--needs", needs, "--", ...COMMAND];
    assert.equal(gate(args("success"), ENV, QUIET), 0);
    assert.equal(gate(args("cancelled"), ENV, QUIET), 1);
    assert.equal(gate(["--manifest", join(dir, "manifest.json"), "--of", "3", "--dir", join(clean, "absent"), "--needs", "success", "--", ...COMMAND], ENV, QUIET), 1);
  });

  /** Asserts a workflow's wiring of a target's shards and their gate, as SPEC-027's Amendment 2026-12-05 (second) states it. */
  function assertWiring({ workflow, shardsId, gateId, name, manifestPath, evidence, timeouts }) {
    const root = join(HERE, "..", "..", "..");
    const text = readFileSync(join(root, ".github", "workflows", workflow), "utf8");
    const doc = parseYaml(text);
    const manifest = readManifest(join(root, manifestPath));
    const shards = doc.jobs[shardsId];
    const gateJob = doc.jobs[gateId];
    const n = manifest.shards.length;
    // The shards: a static matrix of the manifest's size, every leg to its end.
    assert.deepEqual(shards.strategy.matrix.shard, manifest.shards.map((_, i) => String(i + 1)));
    assert.equal(String(shards.strategy["fail-fast"]), "false");
    assert.equal(shards.name, `${name}, shard \${{ matrix.shard }} of ${n}`);
    const shardRun = shards.steps.map((s) => s.run ?? "").find((r) => r.includes("test-shards.mjs run"));
    assert.ok(shardRun, "a shard step runs test-shards.mjs run");
    assert.match(shardRun, /--shard \$\{\{ matrix\.shard \}\} --of \$\{\{ strategy\.job-total \}\} --index \$\{\{ strategy\.job-index \}\}/);
    assert.ok(shardRun.includes(`--manifest ${manifestPath}`));
    const upload = shards.steps.find((s) => String(s.uses).startsWith("actions/upload-artifact@") && String(s.with?.name).startsWith(`${evidence}-`));
    assert.equal(upload.if, "always()");
    assert.equal(upload.with.name, `${evidence}-\${{ matrix.shard }}-attempt-\${{ github.run_attempt }}`);
    // The account's check: it stops the shard, and it comes before the tests.
    const account = shards.steps.findIndex((s) => (s.run ?? "").includes("IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)"));
    assert.ok(account >= 0, "the account's check");
    assert.ok(shards.steps[account].run.includes("if (-not $elevated) { throw "), "the check stops the shard");
    assert.ok(account < shards.steps.findIndex((s) => (s.run ?? "").includes("test-shards.mjs run")), "the check runs before the tests");
    assert.equal(Number(shards["timeout-minutes"]), timeouts.shard);
    assert.equal(shards["runs-on"], "windows-latest");
    // The gate: under the job's old name, after the shards whatever they concluded, this attempt's records alone.
    assert.equal(gateJob.name, name);
    assert.equal(gateJob.needs, shardsId);
    assert.equal(gateJob.if, "always()");
    assert.equal(gateJob["runs-on"], "ubuntu-24.04");
    assert.equal(Number(gateJob["timeout-minutes"]), timeouts.gate);
    const download = gateJob.steps.find((s) => String(s.uses).startsWith("actions/download-artifact@"));
    assert.equal(download.with.pattern, `${evidence}-*-attempt-\${{ github.run_attempt }}`);
    const gateRun = gateJob.steps.map((s) => s.run ?? "").find((r) => r.includes("test-shards.mjs gate"));
    assert.ok(gateRun.includes(`--needs "\${{ needs.${shardsId}.result }}"`));
    assert.ok(gateRun.includes(`--manifest ${manifestPath} --of ${n} `));
    // The shards and the gate name the same command, and it runs the manifest's target alone.
    const command = (r) => r.slice(r.indexOf(" -- ") + 4).trim();
    assert.equal(command(gateRun), command(shardRun.split("\n").find((l) => l.includes("test-shards.mjs run"))));
    assert.match(command(gateRun), new RegExp(`--test ${manifest.target}$`));
    // The verdict tool requires every shard and the gate by the names GitHub gives them.
    const names = requiredJobs(text).names;
    for (let k = 1; k <= n; k++) assert.ok(names.includes(`${name}, shard ${k} of ${n}`), `shard ${k}`);
    assert.ok(names.includes(name));
    // A change to the runner or the manifest runs the workflow.
    for (const e of ["push", "pull_request"]) for (const p of [".github/ci/test-shards.mjs", manifestPath]) assert.ok(doc.on[e].paths.includes(p), `${e}: ${p}`);
  }

  test("package-ci wires the bundle's shards and gate as SPEC-024's Amendment 2026-12-05 states", () => {
    assertWiring({ workflow: "package-ci.yml", shardsId: "bundle", gateId: "bundle-gate", name: "The setup on the host", manifestPath: ".github/ci/shards/package_bundle_host.json", evidence: "bundle-evidence", timeouts: { shard: 40, gate: 10 } });
  });

  test("rust-ci wires cg-setup's SCM shards and gate as SPEC-024's Amendment 2026-12-05 (second) states", () => {
    assertWiring({ workflow: "rust-ci.yml", shardsId: "check-windows-setup-scm", gateId: "check-windows-setup-scm-gate", name: "cg-setup's SCM tests (windows)", manifestPath: ".github/ci/shards/package_setup_service.json", evidence: "setup-scm-evidence", timeouts: { shard: 30, gate: 10 } });
  });

  test("as a program, an unknown mode or a missing option exits 2", () => {
    const r = spawnSync(process.execPath, [TOOL, "nothing", "--", "x"], { encoding: "utf8" });
    assert.equal(r.status, 2);
    const g = spawnSync(process.execPath, [TOOL, "gate", "--of", "3", "--", "x"], { encoding: "utf8" });
    assert.equal(g.status, 2);
    assert.match(g.stderr, /gate needs --manifest/);
  });
});
