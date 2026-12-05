// SPEC-027's acceptance criteria ci_ac_001 to ci_ac_008 and ci_ac_010, against recorded fixtures
// (fake-github.mjs): no test calls the network. ci_ac_009, the backtest, needs the API and runs
// locally (.github/ci/ci-backtest.mjs); its output is recorded in the handoff that lands the tool.
// The workflows' hygiene (SPEC-027 Scope item 3) is read from this tree's workflow files, and each
// of its checks is also seen refusing a copy changed for it.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, test } from "node:test";
import {
  blobId,
  decideWorkflow,
  filterMatches,
  main,
  parseBudgets,
  parseYaml,
  requiredJobs,
} from "../ci-verdict.mjs";
import {
  after,
  BUDGETS_MD,
  FIXTURE_TOKEN,
  fakeDeps,
  gitBlobId,
  loadFixture,
  REPO_ROOT,
  runsOf,
  setWorkflowText,
  TOOL_PATH,
  workflowText,
} from "./fake-github.mjs";

const SHA_954 = "954c11e4ff9f2ce7dc8084f774d224f0483370fd";
const SHA_3D7 = "3d727f29c195f5627412b815f6ca97cbb7af86d7";
const SHA_F83 = "f834a06b76331e05c29d3aab6e55cce8d8bbd549";
const SHA_B0E = "b0eaff97e36284d38bd07fce159412187fd6515c";
const MERGE_179 = "520fa3344815d6af341901f4d49b29bd289acc00";
const PUSH_954 = ["push", "--sha", SHA_954, "--before", SHA_F83, "--json"];
const PUSH_3D7 = ["push", "--sha", SHA_3D7, "--before", SHA_B0E, "--json"];
const PR = (n) => ["pr", "--number", String(n), "--json"];
const BLOCKING = new Set(["MISSING", "UNDETERMINED", "UNVERIFIED", "STALE", "MERGE_DIFFERS", "UNEXPECTED", "TIMED_OUT", "CANCELLED", "FAIL", "RERUN"]);

const outputs = [];

/** Runs the tool over a fixture; every output is kept for ci_ac_007's token check. */
async function run(fx, argv, opts = {}) {
  const f = fakeDeps(fx, opts);
  const code = await main(argv, f.deps);
  const out = f.output();
  outputs.push(out);
  assert.deepEqual(f.violations, [], "the token goes to the API alone, and logs are fetched by their redirect");
  let report = null;
  if (argv.includes("--json")) report = JSON.parse(out);
  return { code, out, report, calls: f.calls };
}

const wf = (report, name) => {
  const w = report.workflows.find((x) => x.name === name);
  assert.ok(w, `the report names ${name}`);
  return w;
};
const latest = (r) => r.attempts[r.run_attempt];
const pushRun = (fx, file) => runsOf(fx, file, "push")[0];
const prRun = (fx, file) => runsOf(fx, file, "pull_request")[0];

function setJob(r, index, conclusion) {
  const a = latest(r);
  a.jobs[index].conclusion = conclusion;
  a.conclusion = conclusion === "success" ? "success" : conclusion === "cancelled" ? "cancelled" : "failure";
}

function setInProgress(r, jobIndex = 0) {
  const a = latest(r);
  a.status = "in_progress";
  a.conclusion = null;
  a.jobs[jobIndex].status = "in_progress";
  a.jobs[jobIndex].conclusion = null;
  a.jobs[jobIndex].completed_at = null;
}

function workflowNames(fx, sha) {
  return fx.contents[sha].filter((e) => /\.ya?ml$/.test(e.name)).map((e) => parseYaml(fx.blobs[e.sha]).name);
}

describe("the recorded candidates as they are", () => {
  const cases = [
    ["push-954c11e", PUSH_954, "push", SHA_954],
    ["push-3d727f2", PUSH_3D7, "push", SHA_3D7],
    ["pr-177", PR(177), "pull_request", SHA_3D7],
    ["pr-179", PR(179), "pull_request", SHA_954],
    ["pr-180", PR(180), "pull_request", "1c3d7e45f8b6c8730e175aa128e9070dbf5953bf"],
  ];
  for (const [name, argv, event, head] of cases) {
    test(`${name}: ALL GREEN, each workflow GitHub ran PASS and every other NOT_APPLICABLE`, async () => {
      const fx = loadFixture(name);
      const { code, report } = await run(fx, argv);
      assert.equal(report.verdict, "ALL GREEN");
      assert.equal(code, 0);
      const ran = new Set(fx.runs.filter((r) => r.event === event).map((r) => r.name));
      for (const n of workflowNames(fx, head)) {
        assert.equal(wf(report, n).state, ran.has(n) ? "PASS" : "NOT_APPLICABLE", n);
      }
      assert.equal(report.candidate.head, head);
    });
  }

  test("a pull request's candidate line names its head, base, merge commit and tree tested", async () => {
    const fx = loadFixture("pr-179");
    const { report, out } = await run(fx, PR(179));
    assert.equal(report.candidate.base, SHA_F83);
    assert.equal(report.candidate.merge, MERGE_179);
    assert.equal(report.candidate.tree, fx.commits[MERGE_179].tree.sha);
    assert.equal(report.candidate.verifier, gitBlobId(readFileSync(TOOL_PATH)));
    assert.equal(report.candidate.number, 179);
    assert.match(out, /"event": "pull_request"/);
  });

  test("the human output follows CLAUDE.md's report format", async () => {
    const fx = loadFixture("push-954c11e");
    const argv = PUSH_954.filter((a) => a !== "--json");
    const { code, out } = await run(fx, argv);
    assert.equal(code, 0);
    const lines = out.trimEnd().split("\n");
    assert.match(lines[0], new RegExp(`^SHA 954c11e \\(push; head ${SHA_954}, base ${SHA_F83}, merge none, tree [0-9a-f]{40}; verifier [0-9a-f]{40}\\)$`));
    assert.ok(lines.some((l) => /^ {2}rust-ci → PASS +https:\/\/github\.com\/.+\/actions\/runs\/47246702632$/.test(l)), out);
    assert.ok(lines.some((l) => /^ {2}deploy-ci → NOT_APPLICABLE +no push trigger$/.test(l)), out);
    assert.equal(lines.at(-1), "Verdict: ALL GREEN");
  });
});

describe("ci_ac_001: each state and verdict, with its exit code", () => {
  test("PENDING gives IN PROGRESS, exit 2, and no log is read", async () => {
    const fx = loadFixture("push-954c11e");
    setInProgress(pushRun(fx, "rust-ci.yml"));
    const { code, report, calls } = await run(fx, PUSH_954);
    assert.equal(wf(report, "rust-ci").state, "PENDING");
    assert.equal(report.verdict, "IN PROGRESS");
    assert.equal(code, 2);
    assert.ok(!calls.some((c) => c.includes("/logs")), "no log is read while a run is going");
  });

  for (const [conclusion, state] of [["failure", "FAIL"], ["cancelled", "CANCELLED"], ["timed_out", "TIMED_OUT"]]) {
    test(`a job concluded ${conclusion} gives ${state}, FAILURES, exit 1`, async () => {
      const fx = loadFixture("push-954c11e");
      setJob(pushRun(fx, "ts-ci.yml"), 1, conclusion);
      const { code, report } = await run(fx, PUSH_954);
      assert.equal(wf(report, "ts-ci").state, state);
      assert.equal(report.verdict, "FAILURES");
      assert.equal(code, 1);
    });
  }

  test("an expected workflow with no run, once every run has completed, gives MISSING", async () => {
    const fx = loadFixture("push-954c11e");
    fx.runs = fx.runs.filter((r) => r !== pushRun(fx, "rust-ci.yml"));
    const { code, report } = await run(fx, PUSH_954);
    assert.equal(wf(report, "rust-ci").state, "MISSING");
    assert.equal(code, 1);
  });

  test("a run whose jobs the tool cannot derive gives UNDETERMINED", async () => {
    const fx = loadFixture("push-954c11e");
    const text = workflowText(fx, SHA_954, "ts-ci.yml").replace(
      "\njobs:\n",
      "\njobs:\n  dynamic:\n    name: dynamic\n    runs-on: ubuntu-latest\n    strategy:\n      matrix: ${{ fromJSON(vars.MATRIX) }}\n    steps:\n      - run: echo\n",
    );
    setWorkflowText(fx, SHA_954, "ts-ci.yml", text);
    const { code, report } = await run(fx, PUSH_954);
    assert.equal(wf(report, "ts-ci").state, "UNDETERMINED");
    assert.equal(code, 1);
  });

  test("a workflow the reader cannot parse, with a run, gives UNDETERMINED", async () => {
    const fx = loadFixture("push-954c11e");
    const text = workflowText(fx, SHA_954, "rust-ci.yml").replace("permissions:\n  contents: read", "permissions: &perm\n  contents: read");
    setWorkflowText(fx, SHA_954, "rust-ci.yml", text);
    const { report } = await run(fx, PUSH_954);
    const w = report.workflows.find((x) => x.path === ".github/workflows/rust-ci.yml");
    assert.equal(w.state, "UNDETERMINED");
  });

  test("a merge commit on another base gives STALE", async () => {
    const fx = loadFixture("pr-179");
    fx.mainTip = SHA_3D7;
    fx.commits[SHA_3D7] = loadFixture("pr-177").commits[SHA_3D7];
    const { code, report } = await run(fx, PR(179));
    assert.equal(wf(report, "rust-ci").state, "STALE");
    assert.equal(code, 1);
  });

  test("a merge tree that differs from the head's gives MERGE_DIFFERS", async () => {
    const fx = loadFixture("pr-179");
    fx.commits[MERGE_179].tree.sha = "1111111111111111111111111111111111111111";
    const { code, report } = await run(fx, PR(179));
    assert.equal(wf(report, "ts-ci").state, "MERGE_DIFFERS");
    assert.equal(code, 1);
  });

  test("a log without the checkout's fetch line gives UNVERIFIED", async () => {
    const fx = loadFixture("push-954c11e");
    const job = latest(pushRun(fx, "package-ci.yml")).jobs[2];
    fx.logs[job.id] = fx.logs[job.id].split("\n").filter((l) => !l.includes(" fetch ")).join("\n");
    const { code, report } = await run(fx, PUSH_954);
    assert.equal(wf(report, "package-ci").state, "UNVERIFIED");
    assert.equal(code, 1);
  });

  test("a run of a workflow the tool found NOT_APPLICABLE gives UNEXPECTED", async () => {
    const fx = loadFixture("push-954c11e");
    const r = structuredClone(pushRun(fx, "rust-ci.yml"));
    r.id = 1;
    r.name = "markdown-lint";
    r.path = ".github/workflows/markdown-lint.yml";
    latest(r).jobs = [{ ...latest(r).jobs[0], id: 2, name: "Lint Markdown" }];
    fx.runs.push(r);
    const { code, report } = await run(fx, PUSH_954);
    assert.equal(wf(report, "markdown-lint").state, "UNEXPECTED");
    assert.equal(code, 1);
  });

  test("a run of a workflow the candidate's tree does not hold gives UNEXPECTED", async () => {
    const fx = loadFixture("push-954c11e");
    const r = structuredClone(pushRun(fx, "rust-ci.yml"));
    r.id = 5;
    r.name = "gone";
    r.path = ".github/workflows/gone.yml";
    fx.runs.push(r);
    const { code, report } = await run(fx, PUSH_954);
    const w = report.workflows.find((x) => x.path === ".github/workflows/gone.yml");
    assert.equal(w.state, "UNEXPECTED");
    assert.equal(code, 1);
  });

  test("a pass after a failed attempt gives RERUN", async () => {
    const fx = loadFixture("push-954c11e");
    const r = pushRun(fx, "rust-ci.yml");
    const first = structuredClone(latest(r));
    first.conclusion = "failure";
    first.jobs[0].conclusion = "failure";
    r.attempts = { 1: first, 2: latest(r) };
    r.run_attempt = 2;
    const { code, report } = await run(fx, PUSH_954);
    assert.equal(wf(report, "rust-ci").state, "RERUN");
    assert.equal(code, 1);
  });

  test("an API error gives TOOL ERROR, exit 3", async () => {
    const fx = loadFixture("push-954c11e");
    const { code, report } = await run(fx, PUSH_954, { fail: { "actions/runs": { status: 502 } } });
    assert.equal(report.verdict, "TOOL ERROR");
    assert.equal(code, 3);
  });

  test("a rate limit gives TOOL ERROR, exit 3", async () => {
    const fx = loadFixture("pr-179");
    const fail = { "pulls/179/files": { status: 403, message: "API rate limit exceeded", headers: { "x-ratelimit-remaining": "0", "x-ratelimit-reset": "1764900000" } } };
    const { code, report } = await run(fx, PR(179), { fail });
    assert.equal(code, 3);
    assert.match(report.error, /rate limit/);
  });

  test("more runs than the tool reads is a tool error, never a list cut short", async () => {
    const fx = loadFixture("push-954c11e");
    const extra = Array.from({ length: 1000 }, (_, k) => ({ ...structuredClone(pushRun(fx, "rust-ci.yml")), id: 10_000 + k, head_sha: "9".repeat(40) }));
    fx.runs.push(...extra);
    const { code, report } = await run(fx, PUSH_954);
    assert.equal(code, 3);
    assert.match(report.error, /past the tool's cap/);
  });

  test("more jobs of a run than the tool reads is a tool error", async () => {
    const fx = loadFixture("push-954c11e");
    const a = latest(pushRun(fx, "ts-ci.yml"));
    a.jobs.push(...Array.from({ length: 300 }, (_, k) => ({ ...a.jobs[0], id: 20_000 + k, name: `extra ${k}` })));
    const { code, report } = await run(fx, PUSH_954);
    assert.equal(code, 3);
    assert.match(report.error, /jobs, past the tool's cap/);
  });

  test("a missing object gives TOOL ERROR, exit 3", async () => {
    const fx = loadFixture("push-954c11e");
    delete fx.commits[SHA_954];
    const { code } = await run(fx, PUSH_954);
    assert.equal(code, 3);
  });
});

describe("ci_ac_002: the base and the tree a pull request's run tested", () => {
  const OLD_BASE = SHA_3D7;

  test("STALE is not ALL GREEN", async () => {
    const fx = loadFixture("pr-179");
    fx.mainTip = "2222222222222222222222222222222222222222";
    fx.commits[fx.mainTip] = { sha: fx.mainTip, tree: { sha: "3333333333333333333333333333333333333333" }, parents: [{ sha: SHA_954 }] };
    const { report } = await run(fx, PR(179));
    assert.equal(report.verdict, "FAILURES");
    for (const w of report.workflows) assert.ok(w.state === "STALE" || w.state === "NOT_APPLICABLE", w.name);
  });

  test("a series' next commit after its parent landed by fast-forward is not STALE", async () => {
    const fx = loadFixture("pr-179");
    // The run tested 954c11e merged into 3d727f2; since then f834a06, the head's parent, landed.
    fx.commits[MERGE_179].parents = [{ sha: OLD_BASE }, { sha: SHA_954 }];
    fx.mainTip = SHA_F83;
    const { code, report } = await run(fx, PR(179));
    assert.equal(report.verdict, "ALL GREEN");
    assert.equal(code, 0);
  });

  test("a series' next commit after its parent landed by cherry-pick is not STALE", async () => {
    const fx = loadFixture("pr-179");
    fx.commits[MERGE_179].parents = [{ sha: OLD_BASE }, { sha: SHA_954 }];
    const picked = "4444444444444444444444444444444444444444";
    fx.commits[picked] = { sha: picked, tree: { sha: fx.commits[SHA_F83].tree.sha }, parents: [{ sha: OLD_BASE }] };
    fx.mainTip = picked;
    const { code } = await run(fx, PR(179));
    assert.equal(code, 0);
  });

  test("a tip whose tree differs from the head's parent's is STALE", async () => {
    const fx = loadFixture("pr-179");
    fx.commits[MERGE_179].parents = [{ sha: OLD_BASE }, { sha: SHA_954 }];
    const picked = "5555555555555555555555555555555555555555";
    fx.commits[picked] = { sha: picked, tree: { sha: "6666666666666666666666666666666666666666" }, parents: [{ sha: OLD_BASE }] };
    fx.mainTip = picked;
    const { report } = await run(fx, PR(179));
    const w = wf(report, "rust-ci");
    assert.equal(w.state, "STALE");
    assert.equal(w.reason.split("the run tested a merge into").length, 2, "the reason once, for a workflow of two jobs");
  });

  test("the series exception needs the head as the merge's second parent, and a head of one parent", async () => {
    const other = "8888888888888888888888888888888888888888";
    const second = loadFixture("pr-179");
    second.commits[MERGE_179].parents = [{ sha: OLD_BASE }, { sha: other }];
    second.mainTip = SHA_F83;
    assert.equal(wf((await run(second, PR(179))).report, "rust-ci").state, "STALE");
    const merged = loadFixture("pr-179");
    merged.commits[MERGE_179].parents = [{ sha: OLD_BASE }, { sha: SHA_954 }];
    merged.commits[SHA_954].parents = [{ sha: SHA_F83 }, { sha: OLD_BASE }];
    merged.mainTip = SHA_F83;
    assert.equal(wf((await run(merged, PR(179))).report, "rust-ci").state, "STALE");
  });

  test("MERGE_DIFFERS is not ALL GREEN", async () => {
    const fx = loadFixture("pr-180");
    const merge = Object.values(fx.commits).find((c) => c.parents.length === 2);
    merge.tree.sha = "7777777777777777777777777777777777777777";
    const { code, report } = await run(fx, PR(180));
    assert.equal(report.verdict, "FAILURES");
    assert.equal(wf(report, "deploy-ci").state, "MERGE_DIFFERS");
    assert.equal(code, 1);
  });
});

describe("ci_ac_003: the runs that count", () => {
  // The push to main of 3d727f2 and its pull request #177 share a head: each event's runs are
  // listed for the other's candidate, and count for neither.
  test("a push's runs are never evidence for a pull request", async () => {
    const fx = loadFixture("pr-177");
    const keep = prRun(fx, "ts-ci.yml");
    fx.runs = fx.runs.filter((r) => r.event !== "pull_request" || r === keep);
    const { report } = await run(fx, PR(177));
    for (const n of ["rust-ci", "package-ci", "dependency-audit"]) assert.ok(runsOf(fx, `${n}.yml`, "push").length === 1, n);
    for (const n of ["rust-ci", "package-ci", "dependency-audit", "deploy-ci"]) assert.equal(wf(report, n).state, "MISSING", n);
    assert.equal(wf(report, "ts-ci").state, "PASS");
  });

  test("a pull request's runs are never evidence for a push", async () => {
    const fx = loadFixture("push-3d727f2");
    const keep = pushRun(fx, "ts-ci.yml");
    fx.runs = fx.runs.filter((r) => r.event !== "push" || r === keep);
    const { report } = await run(fx, PUSH_3D7);
    for (const n of ["rust-ci", "package-ci", "dependency-audit"]) assert.equal(wf(report, n).state, "MISSING", n);
  });

  test("with no run of the candidate's own event at all, every expected workflow stays PENDING, never green", async () => {
    for (const [name, argv, event] of [["pr-177", PR(177), "pull_request"], ["push-3d727f2", PUSH_3D7, "push"]]) {
      const fx = loadFixture(name);
      fx.runs = fx.runs.filter((r) => r.event !== event);
      const { code, report } = await run(fx, argv);
      assert.equal(report.verdict, "IN PROGRESS", name);
      assert.equal(code, 2);
      for (const n of ["rust-ci", "ts-ci", "package-ci", "dependency-audit"]) assert.equal(wf(report, n).state, "PENDING", `${name} ${n}`);
      const dayLater = await run(fx, argv, { now: after(fx, 24 * 60) });
      assert.equal(dayLater.report.verdict, "IN PROGRESS", `${name}, a day later`);
      assert.equal(wf(dayLater.report, "rust-ci").state, "PENDING");
    }
  });

  for (const [what, change] of [
    ["another SHA", (r) => { r.head_sha = "8888888888888888888888888888888888888888"; }],
    ["another branch", (r) => { r.head_branch = "feat/elsewhere"; }],
  ]) {
    test(`a push run of ${what} is ignored`, async () => {
      const fx = loadFixture("push-954c11e");
      change(pushRun(fx, "rust-ci.yml"));
      const { report } = await run(fx, PUSH_954);
      assert.equal(wf(report, "rust-ci").state, "MISSING");
    });
  }

  test("a pull request's run of another number, branch or SHA is ignored", async () => {
    for (const change of [
      (r) => { r.pull_requests = [{ ...r.pull_requests[0], number: 178 }]; },
      (r) => { r.head_branch = "feat/elsewhere"; },
      (r) => { r.head_sha = "8888888888888888888888888888888888888888"; },
    ]) {
      const fx = loadFixture("pr-179");
      change(prRun(fx, "rust-ci.yml"));
      const { report } = await run(fx, PR(179));
      assert.equal(wf(report, "rust-ci").state, "MISSING");
    }
  });

  test("an expected workflow with no run, beside runs still going, is PENDING", async () => {
    const fx = loadFixture("push-954c11e");
    fx.runs = fx.runs.filter((r) => r !== pushRun(fx, "rust-ci.yml"));
    setInProgress(pushRun(fx, "ts-ci.yml"));
    const { code, report } = await run(fx, PUSH_954);
    assert.equal(wf(report, "rust-ci").state, "PENDING");
    assert.equal(report.verdict, "IN PROGRESS");
    assert.equal(code, 2);
  });

  test("within 2 minutes of the candidate's first run, a workflow with no run is PENDING", async () => {
    const fx = loadFixture("push-954c11e");
    fx.runs = fx.runs.filter((r) => r !== pushRun(fx, "rust-ci.yml"));
    const first = Math.min(...fx.runs.filter((r) => r.event === "push").map((r) => Date.parse(r.created_at)));
    const { report } = await run(fx, PUSH_954, { now: first + 90_000 });
    assert.equal(wf(report, "rust-ci").state, "PENDING");
  });

  const scheduled = (fx, file, conclusion, status = "completed") => {
    const r = structuredClone(pushRun(fx, "rust-ci.yml"));
    r.id = 9;
    r.event = "schedule";
    r.path = `.github/workflows/${file}`;
    r.name = file.replace(/\.yml$/, "");
    r.attempts = { 1: { status, conclusion, created_at: r.created_at, jobs: [] } };
    r.run_attempt = 1;
    fx.runs.push(r);
  };

  test("a red scheduled run of the pushed SHA makes the push FAILURES, and is not UNEXPECTED", async () => {
    const fx = loadFixture("push-954c11e");
    scheduled(fx, "dependency-audit.yml", "failure");
    const { code, report } = await run(fx, PUSH_954);
    assert.equal(report.verdict, "FAILURES");
    assert.equal(code, 1);
    assert.equal(wf(report, "dependency-audit").state, "PASS");
    assert.equal(report.other.length, 1);
    assert.equal(report.other[0].event, "schedule");
    assert.equal(report.other[0].state, "FAIL");
    assert.ok(!report.workflows.some((w) => w.state === "UNEXPECTED"));
  });

  test("a green scheduled run changes nothing, even of a workflow not applicable to the push", async () => {
    const fx = loadFixture("push-954c11e");
    scheduled(fx, "deploy-ci.yml", "success");
    const { code, report } = await run(fx, PUSH_954);
    assert.equal(code, 0);
    assert.equal(wf(report, "deploy-ci").state, "NOT_APPLICABLE");
  });

  test("a scheduled run still going makes the push at most IN PROGRESS", async () => {
    const fx = loadFixture("push-954c11e");
    scheduled(fx, "dependency-audit.yml", null, "in_progress");
    const { code, report } = await run(fx, PUSH_954);
    assert.equal(report.verdict, "IN PROGRESS");
    assert.equal(code, 2);
  });

  test("release.yml is NOT_APPLICABLE for every push to main", async () => {
    const text = readFileSync(join(REPO_ROOT, ".github", "workflows", "release.yml"), "utf8");
    for (const files of [["agent/src/main.rs"], [".github/workflows/release.yml"], ["README.md", "Cargo.lock"]]) {
      const d = decideWorkflow(text, { event: "push", ref: "main", files: files.map((filename) => ({ filename, status: "modified" })), atLimit: false });
      assert.equal(d.expected, false);
      assert.match(d.reason, /tags/);
    }
    const atLimit = decideWorkflow(text, { event: "push", ref: "main", files: [], atLimit: true });
    assert.equal(atLimit.expected, false);
    const fx = loadFixture("push-954c11e");
    const { report } = await run(fx, PUSH_954);
    assert.equal(wf(report, "release").state, "NOT_APPLICABLE");
  });
});

describe("ci_ac_004: the path matcher", () => {
  const files = (...names) => names.map((filename) => ({ filename, status: "modified" }));
  const decide = (text, event, list, atLimit = false) => decideWorkflow(text, { event, ref: "main", files: list, atLimit });
  const sample = (pattern) => pattern.replaceAll("**/", "a/").replaceAll("**", "a/b.txt").replaceAll("*", "x");
  const workflowsHere = readdirSync(join(REPO_ROOT, ".github", "workflows")).filter((f) => f.endsWith(".yml"));

  test("every paths list of this tree's workflows includes a path each of its patterns names, and no other", () => {
    let lists = 0;
    for (const file of workflowsHere) {
      const text = readFileSync(join(REPO_ROOT, ".github", "workflows", file), "utf8");
      const on = parseYaml(text).on;
      for (const event of ["push", "pull_request"]) {
        const paths = on?.[event]?.paths;
        if (!paths) continue;
        lists++;
        for (const p of paths) {
          if (p.startsWith("!")) continue;
          const later = paths.slice(paths.indexOf(p) + 1).filter((q) => q.startsWith("!"));
          const s = sample(p);
          if (later.some((q) => s.startsWith(q.slice(1).replace("/**", "/")))) continue;
          assert.equal(decide(text, event, files(s)).expected, true, `${file} ${event}: ${p} -> ${s}`);
        }
        const none = decide(text, event, files("zz-none/none.txt"));
        assert.equal(none.expected, false, `${file} ${event}`);
        assert.match(none.reason, /zz-none\/none\.txt/);
      }
    }
    assert.ok(lists >= 14, `the tree's workflows hold ${lists} paths lists`);
  });

  test("deploy-ci's negation leaves out deploy/windows/ and keeps the rest of deploy/", () => {
    const text = readFileSync(join(REPO_ROOT, ".github", "workflows", "deploy-ci.yml"), "utf8");
    assert.equal(decide(text, "pull_request", files("deploy/windows/msi/Package.wxs")).expected, false);
    assert.equal(decide(text, "pull_request", files("deploy/docker/compose.yml")).expected, true);
    assert.equal(decide(text, "pull_request", files("deploy/windows/msi/Package.wxs", "LICENSE")).expected, true);
  });

  test("**/ also matches no directory, * stays within one segment, ** crosses them", () => {
    assert.equal(filterMatches(["**/*.md"], "README.md"), true);
    assert.equal(filterMatches(["**/*.md"], "docs/a/b.md"), true);
    assert.equal(filterMatches(["**/*.md"], "README.txt"), false);
    assert.equal(filterMatches(["services/*/package.json"], "services/api/package.json"), true);
    assert.equal(filterMatches(["services/*/package.json"], "services/api/x/package.json"), false);
    assert.equal(filterMatches(["agent/**"], "agent/cg-agent/src/lib.rs"), true);
    assert.equal(filterMatches(["agent/**"], "agentx/a.rs"), false);
    assert.equal(filterMatches(["Cargo.lock"], "agent/Cargo.lock"), false);
  });

  test("patterns are read in order: a negation excludes, a later positive includes again", () => {
    const list = ["deploy/**", "!deploy/windows/**", "deploy/windows/keep.txt"];
    assert.equal(filterMatches(list, "deploy/windows/a.wxs"), false);
    assert.equal(filterMatches(list, "deploy/windows/keep.txt"), true);
    assert.equal(filterMatches(list, "deploy/docker/a.yml"), true);
  });

  test("paths-ignore: runs unless every changed file is ignored", () => {
    const text = "name: x\non:\n  push:\n    branches: [main]\n    paths-ignore:\n      - \"docs/**\"\n      - \"!docs/keep.md\"\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n";
    assert.equal(decide(text, "push", files("docs/a.md")).expected, false);
    assert.equal(decide(text, "push", files("docs/a.md", "src/x.ts")).expected, true);
    assert.equal(decide(text, "push", files("docs/keep.md")).expected, true);
  });

  test("with no changed file, no paths filter is met and paths-ignore ignores every file", () => {
    const rust = readFileSync(join(REPO_ROOT, ".github", "workflows", "rust-ci.yml"), "utf8");
    assert.equal(decide(rust, "push", []).expected, false);
    const ignore = "name: x\non:\n  push:\n    paths-ignore: [\"docs/**\"]\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n";
    assert.equal(decide(ignore, "push", []).expected, false);
  });

  test("a trigger the reader does not implement makes the workflow expected", () => {
    const base = (on) => "name: x\non:\n" + on + "jobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n";
    for (const on of [
      "  pull_request:\n    types: [closed]\n    paths: [\"src/**\"]\n",
      "  pull_request:\n    paths: [\"src/**\"]\n    paths-ignore: [\"docs/**\"]\n",
      "  pull_request:\n    branches: [main]\n    branches-ignore: [dev]\n    paths: [\"src/**\"]\n",
      "  pull_request:\n    paths: {}\n",
    ]) assert.equal(decide(base(on), "pull_request", files("zz-none/none.txt")).expected, true, on);
  });

  test("a rename counts under both names, a deletion under its name, a root file at the root", () => {
    const rust = readFileSync(join(REPO_ROOT, ".github", "workflows", "rust-ci.yml"), "utf8");
    const md = readFileSync(join(REPO_ROOT, ".github", "workflows", "markdown-lint.yml"), "utf8");
    const deploy = readFileSync(join(REPO_ROOT, ".github", "workflows", "deploy-ci.yml"), "utf8");
    const renamed = [{ filename: "docs/x.md", status: "renamed", previous_filename: "agent/x.rs" }];
    assert.equal(decide(rust, "push", renamed).expected, true);
    assert.equal(decide(md, "push", renamed).expected, true);
    assert.equal(decide(rust, "push", [{ filename: "agent/cg-agent/src/x.rs", status: "removed" }]).expected, true);
    assert.equal(decide(rust, "push", files("Cargo.lock")).expected, true);
    assert.equal(decide(deploy, "pull_request", files("LICENSE")).expected, true);
    assert.equal(decide(rust, "push", files("LICENSE")).expected, false);
  });

  for (const pattern of ["src/?.txt", "src/[ab].txt", "src/a].txt", "src/a+.txt", "src/a\\*.txt"]) {
    test(`a pattern with an unsupported construct (${pattern}) makes the workflow expected`, () => {
      const text = `name: x\non:\n  push:\n    branches: [main]\n    paths:\n      - "${pattern.replace(/\\/g, "\\\\")}"\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n`;
      const d = decide(text, "push", files("zz-none/none.txt"));
      assert.equal(d.expected, true);
      assert.match(d.reason, /not sure|cannot rule/i);
    });
  }

  test("an unsupported branch pattern makes the workflow expected", () => {
    const text = "name: x\non:\n  push:\n    branches: [\"ma?n\"]\n    paths: [\"src/**\"]\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n";
    assert.equal(decide(text, "push", files("zz-none/none.txt")).expected, true);
  });

  test("pull_request_target, workflow_run and merge_group triggers make the workflow expected", () => {
    for (const trigger of ["pull_request_target", "workflow_run", "merge_group"]) {
      const text = `name: x\non:\n  ${trigger}:\n  push:\n    paths: ["src/**"]\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n`;
      assert.equal(decide(text, "push", files("zz-none/none.txt")).expected, true, trigger);
    }
  });

  test("an unsupported construct with no run is PENDING, then MISSING", async () => {
    const fx = loadFixture("push-954c11e");
    setWorkflowText(fx, SHA_954, "odd.yml", "name: odd\non:\n  push:\n    branches: [main]\n    paths: [\"src/?.txt\"]\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n");
    const first = Math.min(...fx.runs.filter((r) => r.event === "push").map((r) => Date.parse(r.created_at)));
    const early = await run(fx, PUSH_954, { now: first + 60_000 });
    assert.equal(wf(early.report, "odd").state, "PENDING");
    const late = await run(fx, PUSH_954);
    assert.equal(wf(late.report, "odd").state, "MISSING");
    assert.equal(late.code, 1);
  });

  test("NOT_APPLICABLE carries its evidence: the changed files and the patterns", async () => {
    const fx = loadFixture("push-954c11e");
    const { report } = await run(fx, PUSH_954);
    const w = wf(report, "markdown-lint");
    assert.match(w.reason, /Cargo\.lock/);
    assert.match(w.reason, /\*\*\/\*\.md/);
  });
});

describe("ci_ac_005: the API's limits", () => {
  const rust = () => readFileSync(join(REPO_ROOT, ".github", "workflows", "rust-ci.yml"), "utf8");
  const many = (n) => Array.from({ length: n }, (_, k) => ({ filename: `zz/${k}.txt`, status: "added" }));

  test("a push's diff of 300 files makes a workflow its known files do not meet expected", () => {
    assert.equal(decideWorkflow(rust(), { event: "push", ref: "main", files: many(299), atLimit: false }).expected, false);
    assert.equal(decideWorkflow(rust(), { event: "push", ref: "main", files: many(300), atLimit: true }).expected, true);
  });

  test("the tool sets the limit from the compare response and the pull request's files", async () => {
    const fx = loadFixture("push-954c11e");
    fx.compare.files = many(300);
    const { report } = await run(fx, PUSH_954);
    for (const n of ["markdown-lint", "schema-validation", "infra-ci"]) assert.notEqual(wf(report, n).state, "NOT_APPLICABLE", n);
    const fx2 = loadFixture("push-954c11e");
    fx2.compare.total_commits = 1001;
    const r2 = await run(fx2, PUSH_954);
    assert.notEqual(wf(r2.report, "markdown-lint").state, "NOT_APPLICABLE");
    const fx3 = loadFixture("pr-180");
    fx3.pull.changed_files = 3000;
    const r3 = await run(fx3, PR(180));
    assert.notEqual(wf(r3.report, "dependency-audit").state, "NOT_APPLICABLE");
  });
});

describe("ci_ac_006: retries, skipped and absent jobs", () => {
  test("a pass after a failed earlier run of the same workflow and candidate gives RERUN, and lists it", async () => {
    const fx = loadFixture("push-954c11e");
    const r = pushRun(fx, "rust-ci.yml");
    const earlier = structuredClone(r);
    earlier.id = 3;
    earlier.created_at = "2026-12-04T01:40:00Z";
    latest(earlier).conclusion = "failure";
    latest(earlier).jobs[0].conclusion = "failure";
    fx.runs.push(earlier);
    const { report } = await run(fx, PUSH_954);
    const w = wf(report, "rust-ci");
    assert.equal(w.state, "RERUN");
    assert.ok(w.earlier.some((e) => e.run === 3 && e.conclusion === "failure"));
  });

  for (const conclusion of ["skipped", "neutral", "action_required"]) {
    test(`a ${conclusion} job gives FAIL`, async () => {
      const fx = loadFixture("push-954c11e");
      setJob(pushRun(fx, "dependency-audit.yml"), 0, conclusion);
      const { report } = await run(fx, PUSH_954);
      assert.equal(wf(report, "dependency-audit").state, "FAIL");
      assert.match(JSON.stringify(wf(report, "dependency-audit").jobs), new RegExp(conclusion));
    });
  }

  test("a required job absent from a completed run gives FAIL", async () => {
    const fx = loadFixture("push-954c11e");
    latest(pushRun(fx, "package-ci.yml")).jobs.splice(1, 1);
    const { report } = await run(fx, PUSH_954);
    const w = wf(report, "package-ci");
    assert.equal(w.state, "FAIL");
    assert.ok(w.jobs.some((j) => j.state === "FAIL" && /absent/.test(j.reason)));
  });

  test("a job the workflow file does not hold gives UNDETERMINED", async () => {
    const fx = loadFixture("push-954c11e");
    const a = latest(pushRun(fx, "ts-ci.yml"));
    a.jobs.push({ ...a.jobs[0], id: 4, name: "a job of another file" });
    const { report } = await run(fx, PUSH_954);
    assert.equal(wf(report, "ts-ci").state, "UNDETERMINED");
  });

  test("the required jobs come from the candidate's own workflow file", () => {
    const fx = loadFixture("pr-180");
    const text = workflowText(fx, fx.head, "package-ci.yml");
    assert.deepEqual(requiredJobs(text).names.sort(), ["P0 probe: the setup on the host, passes AB", "P0 probe: the setup on the host, passes BA"]);
  });

  test("a required job absent from a run still going is PENDING", async () => {
    const fx = loadFixture("push-954c11e");
    const r = pushRun(fx, "package-ci.yml");
    setInProgress(r);
    latest(r).jobs.splice(1, 1);
    const { code, report } = await run(fx, PUSH_954);
    const w = wf(report, "package-ci");
    assert.equal(w.state, "PENDING");
    assert.ok(w.jobs.some((j) => j.state === "PENDING" && /not started/.test(j.reason)));
    assert.equal(code, 2);
  });

  test("a run that concluded other than success is FAIL even when each required job passed", async () => {
    const fx = loadFixture("push-954c11e");
    latest(pushRun(fx, "rust-ci.yml")).conclusion = "failure";
    const { code, report } = await run(fx, PUSH_954);
    const w = wf(report, "rust-ci");
    assert.equal(w.state, "FAIL");
    assert.match(w.reason, /the run concluded failure/);
    assert.equal(code, 1);
  });

  test("the jobs cannot be derived: a reusable workflow, a shared name, another expression, a value not a literal", () => {
    const head = "name: j\non: push\njobs:\n";
    const job = (id, body) => `  ${id}:\n` + body.map((l) => `    ${l}`).join("\n") + "\n";
    const plain = ["runs-on: ubuntu-latest", "steps:", "  - run: echo"];
    const cases = [
      head + job("call", ["uses: ./.github/workflows/other.yml"]),
      head + job("a", ["name: same", ...plain]) + job("b", ["name: same", ...plain]),
      head + job("a", ["name: build ${{ github.ref }}", ...plain]),
      head + job("a", ["name: build ${{ matrix.os }} ${{ github.ref }}", "strategy:", "  matrix:", "    os: [linux]", ...plain]),
      head + job("a", ["strategy:", "  matrix:", "    os: [linux, \"${{ vars.OS }}\"]", ...plain]),
      head + job("a", ["strategy: ${{ fromJSON(vars.S) }}", ...plain]),
      head + job("a", ["name: [a, b]", ...plain]),
      head + job("a", ["strategy:", "  matrix: {}", ...plain]),
    ];
    for (const text of cases) assert.ok(requiredJobs(text).undetermined, text);
    const named = head + job("a", ["name: build on ${{ matrix.os }}", "strategy:", "  matrix:", "    os: [linux, windows]", ...plain]);
    assert.deepEqual(requiredJobs(named).names, ["build on linux", "build on windows"]);
  });

  test("an earlier run of the same workflow still going keeps the workflow PENDING", async () => {
    const fx = loadFixture("push-954c11e");
    const earlier = structuredClone(pushRun(fx, "rust-ci.yml"));
    earlier.id = 6;
    earlier.created_at = "2026-12-04T01:40:00Z";
    setInProgress(earlier);
    fx.runs.push(earlier);
    const { code, report } = await run(fx, PUSH_954);
    assert.equal(wf(report, "rust-ci").state, "PENDING");
    assert.equal(code, 2);
  });

  test("a run holding two jobs of one name is UNDETERMINED", async () => {
    const fx = loadFixture("push-954c11e");
    const a = latest(pushRun(fx, "rust-ci.yml"));
    a.jobs.push({ ...a.jobs[0], id: 7 });
    const { report } = await run(fx, PUSH_954);
    assert.equal(wf(report, "rust-ci").state, "UNDETERMINED");
  });

  test("a static matrix counts once per combination", () => {
    const text = "name: m\non: push\njobs:\n  t:\n    name: test\n    runs-on: ubuntu-latest\n    strategy:\n      matrix:\n        os: [linux, windows]\n        node: [\"20\", \"22\"]\n    steps:\n      - run: echo\n  u:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n";
    assert.deepEqual(requiredJobs(text).names, ["test (linux, 20)", "test (linux, 22)", "test (windows, 20)", "test (windows, 22)", "u"]);
    assert.ok(requiredJobs(text.replace("        node: [\"20\", \"22\"]\n", "        include:\n          - os: mac\n")).undetermined);
  });
});

describe("ci_ac_007: main's copy, and the token", () => {
  test("a copy whose blob differs from origin/main's exits 3 before any API call", async () => {
    const fx = loadFixture("push-954c11e");
    const { code, out, calls } = await run(fx, PUSH_954.filter((a) => a !== "--json"), { mainBlob: "9999999999999999999999999999999999999999" });
    assert.equal(code, 3);
    assert.match(out, /not main's copy/);
    assert.match(out, /TOOL ERROR/);
    assert.deepEqual(calls, []);
  });

  test("the blob ID is git's", () => {
    assert.equal(blobId(Buffer.from("hello\n")), "ce013625030ba8dba906f756967f9e9ca394464a");
    assert.equal(blobId(readFileSync(TOOL_PATH)), gitBlobId(readFileSync(TOOL_PATH)));
  });

  test("GH_TOKEN is used before the credential helper", async () => {
    const fx = loadFixture("push-954c11e");
    const token = "cg-environment-token-0000000000000000000";
    const f = fakeDeps(fx, { token, env: { GH_TOKEN: token } });
    const git = f.deps.git;
    f.deps.git = (args, input) => {
      if (args[0] === "credential") throw new Error("the credential helper was asked");
      return git(args, input);
    };
    assert.equal(await main(PUSH_954, f.deps), 0);
    assert.deepEqual(f.violations, []);
    assert.ok(!f.output().includes(token));
  });

  test("an API message that echoes the token does not print it", async () => {
    const fx = loadFixture("push-954c11e");
    const { code, out } = await run(fx, PUSH_954, { fail: { "actions/runs": { status: 500, message: `bad credentials ${FIXTURE_TOKEN}` } } });
    assert.equal(code, 3);
    assert.ok(!out.includes(FIXTURE_TOKEN));
  });

  test("no output of any scenario holds the fixture token", () => {
    assert.ok(outputs.length >= 40, `${outputs.length} outputs`);
    for (const out of outputs) assert.ok(!out.includes(FIXTURE_TOKEN));
  });
});

describe("ci_ac_008: the budgets and the workflows' hygiene", () => {
  test("the budgets are read from CLAUDE.md's table", () => {
    const b = parseBudgets(BUDGETS_MD);
    assert.equal(b.get("rust-ci"), 45);
    assert.equal(b.get("package-ci"), 90);
    assert.equal(b.get("ci-tools"), 5);
    assert.equal(b.get("markdown-lint"), 5);
    assert.equal(b.size, 9);
  });

  test("a PENDING workflow past its budget says so", async () => {
    const fx = loadFixture("push-954c11e");
    const r = pushRun(fx, "rust-ci.yml");
    setInProgress(r);
    const now = Date.parse(r.created_at) + 50 * 60_000;
    const { code, out } = await run(fx, PUSH_954.filter((a) => a !== "--json"), { now });
    assert.equal(code, 2);
    assert.match(out, /rust-ci → PENDING \(over budget, 50 of 45 min\)/);
  });

  test("an expected workflow without a row takes the table's largest budget, and the report says so", async () => {
    const fx = loadFixture("push-954c11e");
    setInProgress(pushRun(fx, "rust-ci.yml"));
    const claudeMd = BUDGETS_MD.replace("| rust-ci | 45 min |\n", "");
    const { report } = await run(fx, PUSH_954, { claudeMd });
    const w = wf(report, "rust-ci");
    assert.equal(w.budget.minutes, 90);
    assert.match(w.budget.note, /no row/);
  });

  for (const [what, claudeMd] of [
    ["no table", BUDGETS_MD.replace("| Workflow | Budget |", "| Workflow | Time |")],
    ["a row it cannot read", BUDGETS_MD.replace("| 45 min |", "| soon |")],
    ["an empty table", BUDGETS_MD.replace(/\| [a-z].*\n/g, "")],
  ]) {
    test(`a CLAUDE.md with ${what} exits 3`, async () => {
      const fx = loadFixture("push-954c11e");
      const { code, report } = await run(fx, PUSH_954, { claudeMd });
      assert.equal(code, 3);
      assert.equal(report.verdict, "TOOL ERROR");
    });
  }

  const HYGIENE = ["rust-ci.yml", "ts-ci.yml", "dependency-audit.yml", "package-ci.yml", "ci-tools.yml", "markdown-lint.yml", "schema-validation.yml", "infra-ci.yml"];
  const SAVE_IF = "${{ github.event_name == 'push' && github.ref == 'refs/heads/main' }}";

  /** What breaks SPEC-027 Scope item 3 in a workflow's text. */
  function hygieneProblems(text) {
    const problems = [];
    const jobs = parseYaml(text).jobs;
    for (const [id, job] of Object.entries(jobs)) {
      if (!("timeout-minutes" in job)) problems.push(`${id}: no timeout-minutes`);
      const uses = [job.uses, ...(job.steps ?? []).map((s) => s.uses)].filter((u) => u !== undefined);
      for (const u of uses) if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_./-]+@[0-9a-f]{40}$/.test(u)) problems.push(`${id}: ${u} is not pinned by commit`);
      for (const s of job.steps ?? []) {
        if (typeof s.uses !== "string" || !s.uses.startsWith("actions-rust-lang/setup-rust-toolchain@")) continue;
        if (s.with?.["cache-on-failure"] !== "false") problems.push(`${id}: cache-on-failure is not "false"`);
        if (s.with?.["cache-save-if"] !== SAVE_IF) problems.push(`${id}: the cache is saved outside a push to main`);
      }
    }
    return problems;
  }

  for (const file of HYGIENE) {
    test(`${file}: every job has a timeout, every action is pinned by commit, Rust caches save from main's pushes alone`, () => {
      const text = readFileSync(join(REPO_ROOT, ".github", "workflows", file), "utf8");
      assert.deepEqual(hygieneProblems(text), []);
    });
  }

  test("each hygiene check refuses a copy changed for it", () => {
    const rust = readFileSync(join(REPO_ROOT, ".github", "workflows", "rust-ci.yml"), "utf8");
    const noTimeout = rust.replace(/\n {4}timeout-minutes: \d+/, "");
    assert.ok(hygieneProblems(noTimeout).some((p) => /timeout/.test(p)));
    const byTag = rust.replace(/actions\/checkout@[0-9a-f]{40}/, "actions/checkout@v5");
    assert.ok(hygieneProblems(byTag).some((p) => /pinned/.test(p)));
    const onFailure = rust.replace('cache-on-failure: "false"', 'cache-on-failure: "true"');
    assert.ok(hygieneProblems(onFailure).some((p) => /cache-on-failure/.test(p)));
    const saveEverywhere = rust.replace(`cache-save-if: ${SAVE_IF}`, "cache-save-if: true");
    assert.ok(hygieneProblems(saveEverywhere).some((p) => /saved/.test(p)));
  });

  test("ci-tools.yml runs these tests read-only, on a pull request or a push to main that changes the tool or a workflow", () => {
    const doc = parseYaml(readFileSync(join(REPO_ROOT, ".github", "workflows", "ci-tools.yml"), "utf8"));
    assert.deepEqual(Object.keys(doc.on).sort(), ["pull_request", "push"]);
    assert.deepEqual(doc.on.push.branches, ["main"]);
    for (const e of ["push", "pull_request"]) assert.deepEqual(doc.on[e].paths, [".github/ci/**", ".github/workflows/**"]);
    assert.deepEqual(doc.permissions, { contents: "read" });
    const steps = Object.values(doc.jobs).flatMap((j) => j.steps);
    assert.ok(steps.some((s) => s.run === "node --test .github/ci/test/ci-verdict.test.mjs"));
  });
});

describe("ci_ac_010: no early green", () => {
  test("a job concluded red while a run is still going gives FAILURES at once", async () => {
    const fx = loadFixture("push-954c11e");
    setInProgress(pushRun(fx, "rust-ci.yml"));
    setJob(pushRun(fx, "ts-ci.yml"), 0, "failure");
    const { code, report, calls } = await run(fx, PUSH_954);
    assert.equal(report.verdict, "FAILURES");
    assert.equal(code, 1);
    assert.ok(!calls.some((c) => c.includes("/logs")));
  });

  test("a run not completed is PENDING even when each of its jobs reads success", async () => {
    const fx = loadFixture("push-954c11e");
    const a = latest(pushRun(fx, "rust-ci.yml"));
    a.status = "in_progress";
    a.conclusion = null;
    const { code, report, calls } = await run(fx, PUSH_954);
    assert.equal(wf(report, "rust-ci").state, "PENDING");
    assert.equal(code, 2);
    assert.ok(!calls.some((c) => c.includes("/logs")));
  });

  test("a job whose status lags its conclusion is read by its conclusion (push 3d727f2, as recorded)", async () => {
    const fx = loadFixture("push-3d727f2");
    const lagging = fx.runs.flatMap((r) => latest(r).jobs).filter((j) => j.status !== "completed");
    assert.equal(lagging.length, 1);
    assert.equal(lagging[0].conclusion, "success");
    const { code } = await run(fx, PUSH_3D7);
    assert.equal(code, 0);
    lagging[0].conclusion = null;
    const again = await run(fx, PUSH_3D7);
    assert.equal(wf(again.report, "dependency-audit").state, "PENDING");
  });

  test("ALL GREEN only once every run has completed and every log has been read", async () => {
    const fx = loadFixture("push-954c11e");
    const { report, calls } = await run(fx, PUSH_954);
    assert.equal(report.verdict, "ALL GREEN");
    const jobs = fx.runs.filter((r) => r.event === "push").flatMap((r) => latest(r).jobs);
    for (const j of jobs) assert.ok(calls.includes(`actions/jobs/${j.id}/logs`), `log of ${j.name}`);
  });

  test("a log that cannot be read is not green", async () => {
    const fx = loadFixture("pr-179");
    delete fx.logs[latest(prRun(fx, "deploy-ci.yml")).jobs[0].id];
    const { code, report } = await run(fx, PR(179));
    assert.equal(wf(report, "deploy-ci").state, "UNVERIFIED");
    assert.equal(code, 1);
  });

  test("jobs that name different merge commits are UNVERIFIED", async () => {
    const fx = loadFixture("pr-179");
    const job = latest(prRun(fx, "ts-ci.yml")).jobs[0];
    fx.logs[job.id] = fx.logs[job.id].replaceAll(MERGE_179, "abababababababababababababababababababab");
    const { report } = await run(fx, PR(179));
    assert.equal(report.verdict, "FAILURES");
    assert.ok(report.workflows.some((w) => w.state === "UNVERIFIED"));
  });

  test("a pull request job log that checks out another ref or a second commit is UNVERIFIED", async () => {
    for (const change of [
      (log) => log.replace(":refs/remotes/pull/179/merge", ":refs/remotes/origin/main"),
      (log) => `${log}2026-12-04T00:00:00.0000000Z [command]/usr/bin/git -c protocol.version=2 fetch --no-tags origin +${SHA_954}:refs/remotes/origin/other\n`,
      (log) => `${log}2026-12-04T00:00:00.0000000Z [command]/usr/bin/git -c protocol.version=2 fetch --no-tags origin +${SHA_954}:refs/remotes/pull/179/merge\n`,
    ]) {
      const fx = loadFixture("pr-179");
      const job = latest(prRun(fx, "rust-ci.yml")).jobs[0];
      fx.logs[job.id] = change(fx.logs[job.id]);
      const { code, report } = await run(fx, PR(179));
      assert.equal(wf(report, "rust-ci").state, "UNVERIFIED");
      assert.equal(code, 1);
    }
  });

  test("a log whose location is not https is a tool error", async () => {
    const fx = loadFixture("push-954c11e");
    const { code } = await run(fx, PUSH_954, { logLocation: "http://results.fixture.invalid/logs/1" });
    assert.equal(code, 3);
  });

  test("a push log that names another commit is UNVERIFIED", async () => {
    const fx = loadFixture("push-954c11e");
    const job = latest(pushRun(fx, "rust-ci.yml")).jobs[0];
    fx.logs[job.id] = fx.logs[job.id].replaceAll(SHA_954, SHA_F83);
    const { report } = await run(fx, PUSH_954);
    assert.equal(wf(report, "rust-ci").state, "UNVERIFIED");
  });
});

describe("the push form's --before, and the arguments", () => {
  test("without --before, a push event that is not in the repository's events exits 3 and asks for it", async () => {
    const fx = loadFixture("push-954c11e");
    // As recorded on 2026-12-04, the events API listed no PushEvent of 954c11e.
    fx.events = fx.events.filter((e) => e.payload.head !== SHA_954);
    const { code, report } = await run(fx, ["push", "--sha", SHA_954, "--json"]);
    assert.equal(code, 3);
    assert.match(report.error, /--before/);
  });

  test("without --before, the push event's before is used", async () => {
    const fx = loadFixture("push-954c11e");
    fx.events.splice(3, 0, { id: "1", type: "PushEvent", created_at: "2026-12-04T01:49:14Z", payload: { ref: "refs/heads/main", head: SHA_954, before: SHA_F83 } });
    const { code, report } = await run(fx, ["push", "--sha", SHA_954, "--json"]);
    assert.equal(code, 0);
    assert.equal(report.candidate.base, SHA_F83);
  });

  test("a --before that is not an ancestor of --sha exits 3", async () => {
    const fx = loadFixture("push-954c11e");
    fx.compare.status = "diverged";
    const { code } = await run(fx, PUSH_954);
    assert.equal(code, 3);
  });

  for (const argv of [
    ["push", "--sha", "954c11e"],
    ["push", "--sha", SHA_954, "--before", "f834a06"],
    ["pr", "--number", "x"],
    ["pr", "--number", "179", "--base", SHA_F83],
    ["merge", "--sha", SHA_954],
    [],
  ]) {
    test(`arguments ${JSON.stringify(argv)} exit 3`, async () => {
      const fx = loadFixture("push-954c11e");
      const { code } = await run(fx, argv);
      assert.equal(code, 3);
    });
  }
});

describe("the YAML reader", () => {
  test("it reads every workflow of this tree", () => {
    const dir = join(REPO_ROOT, ".github", "workflows");
    for (const file of readdirSync(dir).filter((f) => f.endsWith(".yml"))) {
      const doc = parseYaml(readFileSync(join(dir, file), "utf8"));
      assert.equal(typeof doc.name, "string", file);
      assert.ok(doc.jobs && Object.keys(doc.jobs).length > 0, file);
    }
  });

  test("it reads the shapes the workflows use and refuses what it does not implement", () => {
    const doc = parseYaml(
      [
        "# a comment",
        "name: \"x: y\" # trailing",
        "on:",
        "  push:",
        "    branches: [main, 'b']",
        "  workflow_dispatch:",
        "list:",
        "- a",
        "- 'b # not a comment'",
        "map:",
        "  - key: v",
        "    other: |",
        "      line one",
        "      # not a comment",
        "    last: w",
        "empty: {}",
        "",
      ].join("\n"),
    );
    assert.deepEqual(doc, {
      name: "x: y",
      on: { push: { branches: ["main", "b"] }, workflow_dispatch: null },
      list: ["a", "b # not a comment"],
      map: [{ key: "v", other: "line one\n# not a comment\n", last: "w" }],
      empty: {},
    });
    for (const bad of ["a: &x 1\n", "a: *x\n", "a: !!str 1\n", "a: 1\na: 2\n", "a:\n\t- b\n", "a: [b, [c]]\n", "a: {b: c}\n", "a: \"open\n"]) {
      assert.throws(() => parseYaml(bad), Error, JSON.stringify(bad));
    }
  });
});
