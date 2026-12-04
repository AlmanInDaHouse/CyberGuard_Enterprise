// Records the verdict tool's fixtures (SPEC-027 §Test scenarios) from the API: trimmed copies of
// the responses for pull requests #177, #179 and #180 and the pushes to main of 3d727f2 and
// 954c11e, and the events API's PushEvents. It is run by hand, never in CI, from the repository's
// root: node .github/ci/test/record-fixtures.mjs. It reads with GH_TOKEN or the git credential
// helper's token and writes it nowhere. fixtures/README.md says what each file holds and which
// fields are set to the state at the run's time rather than as the API reads them today.
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { defaultGit, readRepo, readToken } from "../ci-verdict.mjs";

const OUT = join(dirname(fileURLToPath(import.meta.url)), "fixtures");
const CANDIDATES = [
  ["pr-177", { pr: 177 }],
  ["pr-179", { pr: 179 }],
  ["pr-180", { pr: 180 }],
  ["push-3d727f2", { sha: "3d727f29c195f5627412b815f6ca97cbb7af86d7", before: "b0eaff97e36284d38bd07fce159412187fd6515c" }],
  ["push-954c11e", { sha: "954c11e4ff9f2ce7dc8084f774d224f0483370fd", before: "f834a06b76331e05c29d3aab6e55cce8d8bbd549" }],
];
const repo = readRepo(defaultGit);
const token = readToken({ env: process.env, git: defaultGit });
const headers = { Authorization: `Bearer ${token}`, Accept: "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "cg-record-fixtures" };

async function api(path) {
  const r = await fetch(`https://api.github.com/repos/${repo}/${path}`, { headers });
  if (!r.ok) throw new Error(`${path}: HTTP ${r.status}`);
  return r.json();
}
/** A job's log, trimmed to its checkout's fetch lines; the token is never sent to the log's host. */
async function log(jobId) {
  const r = await fetch(`https://api.github.com/repos/${repo}/actions/jobs/${jobId}/logs`, { headers, redirect: "manual" });
  if (r.status !== 302) return null;
  const text = await (await fetch(r.headers.get("location"))).text();
  const keep = text.split(/\r?\n/).filter((l) => /Fetching the repository|fetch --|\[new ref\]|HEAD is now at|checkout --progress|git log -1/.test(l));
  return `${keep.join("\n")}\n`;
}
const trimRun = (r) => ({
  id: r.id, name: r.name, path: r.path, event: r.event, status: r.status, conclusion: r.conclusion, head_sha: r.head_sha,
  head_branch: r.head_branch, run_attempt: r.run_attempt, created_at: r.created_at, updated_at: r.updated_at, html_url: r.html_url,
  pull_requests: r.pull_requests,
});
const trimJob = (j) => ({
  id: j.id, run_id: j.run_id, name: j.name, status: j.status, conclusion: j.conclusion, run_attempt: j.run_attempt, head_sha: j.head_sha,
  started_at: j.started_at, completed_at: j.completed_at, html_url: j.html_url,
});
const trimCommit = (c) => ({ sha: c.sha, tree: { sha: c.tree.sha }, parents: c.parents.map((p) => ({ sha: p.sha })) });
const trimFile = (f) => (f.previous_filename ? { filename: f.filename, status: f.status, previous_filename: f.previous_filename } : { filename: f.filename, status: f.status });

const blobs = {};
mkdirSync(OUT, { recursive: true });
for (const [name, c] of CANDIDATES) {
  const fx = { source: "", repo, recorded: new Date().toISOString().slice(0, 10), edits: ["each response trimmed to the fields the tool reads", "each job log trimmed to its checkout's fetch lines"] };
  const commits = {};
  const commit = async (s) => {
    if (!commits[s]) commits[s] = trimCommit(await api(`git/commits/${s}`));
    return commits[s];
  };
  let head = c.sha;
  if (c.pr) {
    const p = await api(`pulls/${c.pr}`);
    head = p.head.sha;
    fx.source = `PR #${c.pr}, head ${head}`;
    fx.pull = { number: p.number, state: p.state, head: { sha: p.head.sha, ref: p.head.ref }, base: { sha: p.base.sha, ref: p.base.ref }, changed_files: p.changed_files };
    fx.pullFiles = (await api(`pulls/${c.pr}/files?per_page=100&page=1`)).map(trimFile);
  } else {
    const cmp = await api(`compare/${c.before}...${c.sha}`);
    fx.source = `push of ${c.sha} to main, before ${c.before}`;
    fx.before = c.before;
    fx.compare = { base: c.before, head: c.sha, status: cmp.status, ahead_by: cmp.ahead_by, behind_by: cmp.behind_by, total_commits: cmp.total_commits, files: cmp.files.map(trimFile) };
  }
  fx.head = head;
  for (const p of (await commit(head)).parents) await commit(p.sha);
  const listing = await api(`contents/.github/workflows?ref=${head}`);
  const contents = { [head]: listing.map((e) => ({ name: e.name, path: e.path, sha: e.sha, type: e.type })) };
  for (const e of listing) if (e.type === "file") blobs[e.sha] = Buffer.from((await api(`git/blobs/${e.sha}`)).content, "base64").toString("utf8");
  const runs = [];
  const logs = {};
  for (const r of (await api(`actions/runs?head_sha=${head}&per_page=100`)).workflow_runs) {
    const run = trimRun(r);
    run.attempts = {};
    for (let a = 1; a <= r.run_attempt; a++) {
      const at = a === r.run_attempt ? r : await api(`actions/runs/${r.id}/attempts/${a}`);
      const jobs = (await api(`actions/runs/${r.id}/attempts/${a}/jobs?per_page=100`)).jobs.map(trimJob);
      run.attempts[a] = { status: at.status, conclusion: at.conclusion, created_at: at.created_at, jobs };
      if (a === r.run_attempt) for (const j of jobs) {
        const t = await log(j.id);
        if (t !== null) logs[j.id] = t;
      }
    }
    runs.push(run);
  }
  if (c.pr) {
    const merges = new Set();
    for (const t of Object.values(logs)) {
      const m = new RegExp(`\\+([0-9a-f]{40}):refs/remotes/pull/${c.pr}/merge`).exec(t);
      if (m) merges.add(m[1]);
    }
    if (merges.size !== 1) throw new Error(`${name}: the logs name ${merges.size} merge commits`);
    const merge = await commit([...merges][0]);
    for (const p of merge.parents) await commit(p.sha);
    fx.mainTip = merge.parents[0].sha;
    fx.edits.push(`mainTip: main's tip when the pull request's runs were created, the merge commit ${merge.sha}'s first parent (the API reads today's tip)`);
    for (const r of runs) {
      if (r.event === "pull_request" && r.head_branch === fx.pull.head.ref) {
        r.pull_requests = [{ number: fx.pull.number, head: { ref: fx.pull.head.ref, sha: fx.pull.head.sha }, base: { ref: fx.pull.base.ref, sha: fx.pull.base.sha } }];
      }
    }
    fx.edits.push("pull_requests of the pull request's own runs: the entry the API lists while the pull request is open (read after it closed, the API lists none)");
  } else {
    fx.mainTip = head;
    fx.edits.push("mainTip: the pushed commit, main's tip after the push");
  }
  const ordered = { source: fx.source, repo, recorded: fx.recorded, edits: fx.edits, head, before: fx.before, mainTip: fx.mainTip, pull: fx.pull, pullFiles: fx.pullFiles, compare: fx.compare, commits, contents, runs, logs };
  for (const k of Object.keys(ordered)) if (ordered[k] === undefined) delete ordered[k];
  writeFileSync(join(OUT, `${name}.json`), `${JSON.stringify(ordered, null, 1)}\n`);
  console.log(`${name}: ${runs.length} runs, ${Object.keys(logs).length} logs`);
}
writeFileSync(join(OUT, "blobs.json"), `${JSON.stringify(blobs, null, 1)}\n`);
const events = [];
for (let page = 1; page <= 3; page++) {
  for (const e of await api(`events?per_page=100&page=${page}`)) {
    if (e.type === "PushEvent") events.push({ id: e.id, type: e.type, created_at: e.created_at, payload: { ref: e.payload.ref, head: e.payload.head, before: e.payload.before } });
  }
}
const date = new Date().toISOString().slice(0, 10);
writeFileSync(join(OUT, "events.json"), `${JSON.stringify({ source: `GET /repos/${repo}/events, pages 1 to 3, recorded ${date}; the PushEvents alone, trimmed to the fields the tool reads.`, events }, null, 1)}\n`);
console.log(`blobs ${Object.keys(blobs).length}, push events ${events.length}`);
