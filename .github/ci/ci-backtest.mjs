// SPEC-027 Operational item 2 and ci_ac_009: the verdict tool's §3 in a backtest. For historical
// candidates of both events, pushes to main and pull requests, the set of workflows the tool
// expects, judged with the candidate's own commit's workflow files and changed files, must equal
// the set of workflows GitHub ran for that event (scheduled and dispatched runs aside). It reads
// no log, so the logs' retention does not limit it.
// A pull request whose base changed after its last head's runs is skipped, with its reason: the
// API no longer gives the diff GitHub filtered.
//
//   node .github/ci/ci-backtest.mjs [--pushes <n>] [--pulls <n>] [--cache <dir>] [--json <file>]
//
// It runs this tree's copy of the tool, not main's: it is how a change to §3's matcher is checked
// before it lands. It needs the API (GH_TOKEN or the git credential helper), caches every response
// under --cache (default: the system's temporary directory; a new directory reads the API anew), and
// writes nothing else but --json.
// Exit 0 when every candidate judged matches, none failed to be judged, and at least 100 were
// judged, of both events; 1 otherwise.
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { decideWorkflow, defaultGit, listRuns, makeApi, pullFiles, pushFiles, readRepo, readToken, readWorkflows, ToolError } from "./ci-verdict.mjs";

const args = process.argv.slice(2);
const opt = (name, fallback) => {
  const k = args.indexOf(name);
  return k >= 0 ? args[k + 1] : fallback;
};
const maxPushes = Number(opt("--pushes", "1000000"));
const maxPulls = Number(opt("--pulls", "1000000"));
const cacheDir = opt("--cache", join(tmpdir(), "cg-ci-backtest"));
const jsonOut = opt("--json", null);
mkdirSync(cacheDir, { recursive: true });

const repo = readRepo(defaultGit);
const token = readToken({ env: process.env, git: defaultGit });

/** A fetch that answers API GETs from the cache, and stores what the API returns. */
async function cachingFetch(url, init = {}) {
  const key = createHash("sha256").update(url).digest("hex");
  const file = join(cacheDir, `${key}.json`);
  try {
    const c = JSON.parse(readFileSync(file, "utf8"));
    return new Response(c.body, { status: c.status, headers: c.headers });
  } catch {}
  const res = await fetch(url, init);
  const body = await res.text();
  const headers = {};
  for (const h of ["content-type", "link", "location"]) if (res.headers.get(h)) headers[h] = res.headers.get(h);
  if (res.status === 200 || res.status === 404) writeFileSync(file, JSON.stringify({ url, status: res.status, headers, body }));
  else headers["x-ratelimit-remaining"] = res.headers.get("x-ratelimit-remaining") ?? "";
  return new Response(body, { status: res.status, headers });
}

const api = makeApi({ fetch: cachingFetch, token, repo });
const authHeaders = { Authorization: `Bearer ${token}`, Accept: "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "cg-ci-backtest" };

/** The pushes to main, newest first, from the repository's activity: [{ before, after, timestamp }]. */
async function pushesToMain(max) {
  const out = [];
  let url = `https://api.github.com/repos/${repo}/activity?ref=refs%2Fheads%2Fmain&activity_type=push&per_page=100`;
  while (url && out.length < max) {
    const res = await cachingFetch(url, { headers: authHeaders });
    if (res.status !== 200) throw new ToolError(`activity: HTTP ${res.status}`);
    for (const a of await res.json()) out.push({ before: a.before, after: a.after, timestamp: a.timestamp });
    const next = /<([^>]+)>;\s*rel="next"/.exec(res.headers.get("link") ?? "");
    url = next ? next[1] : null;
  }
  return out.slice(0, max);
}

async function pullRequests(max) {
  // Pages can overlap when two pull requests share a creation time: each is kept once, by number.
  const out = new Map();
  for (let page = 1; out.size < max; page++) {
    const list = await api.json(`pulls?state=all&sort=created&direction=desc&per_page=100&page=${page}`);
    for (const pr of list) if (!out.has(pr.number)) out.set(pr.number, pr);
    if (list.length < 100) break;
  }
  return [...out.values()].slice(0, max);
}

const rows = [];
async function judge(candidate, event, head, ref, filesOf, isOwn) {
  try {
    const { files, atLimit } = await filesOf();
    const workflows = await readWorkflows(api, head);
    const decisions = workflows.map((w) => ({ path: w.path, ...decideWorkflow(w.text, { event, ref, files, atLimit }) }));
    const expected = decisions.filter((d) => d.expected).map((d) => d.path).sort();
    const ran = [...new Set((await listRuns(api, head)).filter(isOwn).map((r) => String(r.path).replace(/@.*$/, "")))].sort();
    const match = JSON.stringify(expected) === JSON.stringify(ran);
    const row = { candidate, event, head, files: files.length, atLimit, expected, ran, match };
    if (!match) row.reasons = decisions.filter((d) => expected.includes(d.path) !== ran.includes(d.path)).map((d) => `${d.path}: ${d.reason}`);
    rows.push(row);
  } catch (e) {
    // An error is not a skip: the candidate could not be judged, and the backtest fails.
    rows.push({ candidate, event, head, error: e.message });
  }
}

const pushes = await pushesToMain(Math.max(maxPushes, maxPulls > 0 ? 1_000_000 : 0));
for (const p of pushes.slice(0, maxPushes)) {
  if (/^0+$/.test(p.before)) {
    rows.push({ candidate: `push ${p.after.slice(0, 7)}`, event: "push", head: p.after, skipped: "the branch's creation" });
    continue;
  }
  await judge(`push ${p.after.slice(0, 7)} (${p.timestamp})`, "push", p.after, "main", () => pushFiles(api, p.before, p.after), (r) => r.event === "push" && r.head_sha === p.after && r.head_branch === "main");
}
// A closed pull request's files are its diff against its last base. When that base changed after
// its last head's runs were created, GitHub filtered against another diff, which the API no longer
// gives: the base was retargeted (a stacked pull request), or a commit of the pull request landed
// on main first (a series landed one commit per push). Such a candidate is skipped, with its reason.
const pushTimes = new Map(pushes.map((p) => [p.after, p.timestamp]));
async function baseChangedAfterRuns(pr) {
  const own = (await listRuns(api, pr.head.sha)).filter((r) => r.event === "pull_request" && r.head_branch === pr.head.ref);
  if (own.length === 0) return null;
  const first = own.map((r) => r.created_at).sort()[0];
  for (let page = 1; page <= 5; page++) {
    const events = await api.json(`issues/${pr.number}/timeline?per_page=100&page=${page}`);
    const moved = events.find((e) => e.event === "base_ref_changed" && e.created_at > first);
    if (moved) return `its base was changed at ${moved.created_at}, after its runs of ${first}`;
    if (events.length < 100) break;
  }
  for (const c of await api.json(`pulls/${pr.number}/commits?per_page=100`)) {
    const landed = pushTimes.get(c.sha);
    if (c.sha !== pr.head.sha && landed && landed <= first) return `its commit ${c.sha.slice(0, 7)} landed on main at ${landed}, before its runs of ${first}`;
  }
  return null;
}
for (const pr of await pullRequests(maxPulls)) {
  const why = await baseChangedAfterRuns(pr);
  if (why) {
    rows.push({ candidate: `pull request #${pr.number}`, event: "pull_request", head: pr.head.sha, skipped: why });
    continue;
  }
  await judge(`pull request #${pr.number}`, "pull_request", pr.head.sha, pr.base.ref, () => pullFiles(api, pr), (r) => r.event === "pull_request" && r.head_sha === pr.head.sha && r.head_branch === pr.head.ref);
}

const errors = rows.filter((r) => r.error);
const judged = rows.filter((r) => !r.skipped && !r.error);
const matched = judged.filter((r) => r.match);
const byEvent = (e) => judged.filter((r) => r.event === e).length;
for (const r of rows) {
  if (r.error) console.log(`ERROR ${r.candidate}: ${r.error}`);
  else if (r.skipped) console.log(`SKIP  ${r.candidate}: ${r.skipped}`);
  else if (!r.match) console.log(`DIFF  ${r.candidate}: expected [${r.expected.join(", ")}], GitHub ran [${r.ran.join(", ")}]\n      ${r.reasons.join("\n      ")}`);
}
const withRuns = judged.filter((r) => r.ran.length > 0).length;
console.log(`candidates judged ${judged.length} (pushes to main ${byEvent("push")}, pull requests ${byEvent("pull_request")}; ${withRuns} with at least one run), matched ${matched.length}, different ${judged.length - matched.length}, skipped ${rows.filter((r) => r.skipped).length}, errors ${errors.length}`);
if (jsonOut) writeFileSync(jsonOut, `${JSON.stringify({ repo, generated: new Date().toISOString(), rows }, null, 1)}\n`);
const ok = errors.length === 0 && matched.length === judged.length && judged.length >= 100 && byEvent("push") > 0 && byEvent("pull_request") > 0;
process.exitCode = ok ? 0 : 1;
