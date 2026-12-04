// SPEC-027 §Test scenarios: a GitHub that answers from the recorded fixtures, and the git reader the
// tool takes, so that no test calls the network. A scenario loads a fixture, changes what it needs,
// and runs the tool's main() against it.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = join(HERE, "..", "..", "..");
export const TOOL_PATH = join(HERE, "..", "ci-verdict.mjs");
export const FIXTURE_TOKEN = "cg-fixture-token-never-printed-0123456789";
export const LOG_HOST = "results.fixture.invalid";
const REPO = "AlmanInDaHouse/CyberGuard_Enterprise";

const BLOBS = JSON.parse(readFileSync(join(HERE, "fixtures", "blobs.json"), "utf8"));
const EVENTS = JSON.parse(readFileSync(join(HERE, "fixtures", "events.json"), "utf8")).events;

/** CLAUDE.md's budget table, as *CI monitoring* holds it at the tool's landing. */
export const BUDGETS_MD = [
  "### Mechanism — the verdict tool (SPEC-027)",
  "",
  "Poll every 15 s for the first 2 minutes, then every 60 s.",
  "",
  "| Workflow | Budget |",
  "|---|---|",
  "| markdown-lint, schema-validation, infra-ci, ci-tools | 5 min |",
  "| dependency-audit | 10 min |",
  "| ts-ci | 15 min |",
  "| deploy-ci | 20 min |",
  "| rust-ci | 45 min |",
  "| package-ci | 90 min |",
  "",
  "The tool reads this table from `main`'s CLAUDE.md at each call.",
  "",
].join("\n");

/** The git blob ID of a file's bytes, as `git hash-object` computes it. */
export function gitBlobId(bytes) {
  return createHash("sha1").update(`blob ${bytes.length}\0`).update(bytes).digest("hex");
}

/** A deep copy of a recorded candidate, with the shared workflow texts and events attached. */
export function loadFixture(name) {
  const fx = JSON.parse(readFileSync(join(HERE, "fixtures", `${name}.json`), "utf8"));
  fx.blobs = structuredClone(BLOBS);
  fx.events = structuredClone(EVENTS);
  return fx;
}

/** The latest moment the fixture's runs show, plus `minutes`. */
export function after(fx, minutes = 5) {
  let t = 0;
  for (const r of fx.runs) {
    for (const a of Object.values(r.attempts)) {
      for (const j of a.jobs) if (j.completed_at) t = Math.max(t, Date.parse(j.completed_at));
    }
    t = Math.max(t, Date.parse(r.updated_at), Date.parse(r.created_at));
  }
  return t + minutes * 60_000;
}

/** A run as the API lists it: its latest attempt's status and conclusion. */
function runAt(run, attempt) {
  const { attempts, ...rest } = run;
  const a = attempts[attempt];
  return { ...rest, run_attempt: Number(attempt), status: a.status, conclusion: a.conclusion };
}

/** A workflow's text in the fixture's tree at `sha`, by its file name. */
export function workflowText(fx, sha, file) {
  const entry = fx.contents[sha].find((e) => e.name === file);
  return fx.blobs[entry.sha];
}

/** Replaces a workflow's text in the fixture's tree at `sha`. */
export function setWorkflowText(fx, sha, file, text) {
  const blob = gitBlobId(Buffer.from(text));
  fx.blobs[blob] = text;
  const entry = fx.contents[sha].find((e) => e.name === file);
  if (entry) entry.sha = blob;
  else fx.contents[sha].push({ name: file, path: `.github/workflows/${file}`, sha: blob, type: "file" });
}

/** The fixture's runs of one workflow file and event. */
export function runsOf(fx, file, event) {
  return fx.runs.filter((r) => r.path === `.github/workflows/${file}` && r.event === event);
}

const json = (body, status = 200, headers = {}) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });

/**
 * The tool's dependencies over a fixture. `fail` maps an API path to a status the fake answers
 * with; `mainBlob` is the blob origin/main's copy of the tool has (default: this tree's copy).
 */
export function fakeDeps(fx, opts = {}) {
  const now = opts.now ?? after(fx);
  const token = opts.token ?? FIXTURE_TOKEN;
  const calls = [];
  const violations = [];
  const out = [];
  const selfBytes = readFileSync(TOOL_PATH);
  const mainBlob = opts.mainBlob ?? gitBlobId(selfBytes);
  const claudeMd = opts.claudeMd ?? BUDGETS_MD;

  async function fetchFake(url, init = {}) {
    const u = new URL(url);
    const auth = new Headers(init.headers ?? {}).get("authorization");
    if (u.host === LOG_HOST) {
      if (auth) violations.push(`the token was sent to ${u.host}`);
      if (init.redirect !== "error") violations.push("a log host whose further redirects are followed");
      calls.push(`log ${u.pathname}`);
      const id = u.pathname.split("/").pop();
      if (!(id in fx.logs)) return new Response("not found", { status: 404 });
      return new Response(fx.logs[id], { status: 200, headers: { "content-type": "text/plain" } });
    }
    if (u.host !== "api.github.com") {
      violations.push(`a request to ${u.host}`);
      return new Response("", { status: 404 });
    }
    if (auth !== `Bearer ${token}`) violations.push(`an API request without the token: ${u.pathname}`);
    const prefix = `/repos/${REPO}/`;
    if (!u.pathname.startsWith(prefix)) return json({ message: "Not Found" }, 404);
    const path = u.pathname.slice(prefix.length);
    const q = u.searchParams;
    calls.push(`${path}${u.search}`);
    if (opts.fail && path in opts.fail) {
      const f = opts.fail[path];
      return json({ message: f.message ?? "fixture failure" }, f.status, f.headers ?? {});
    }
    const page = Number(q.get("page") ?? "1");
    const perPage = Number(q.get("per_page") ?? "30");
    const slice = (list) => list.slice((page - 1) * perPage, page * perPage);
    let m;
    if (path === "git/ref/heads/main") return json({ ref: "refs/heads/main", object: { sha: fx.mainTip, type: "commit" } });
    if ((m = /^git\/commits\/([0-9a-f]{40})$/.exec(path))) {
      return fx.commits[m[1]] ? json(fx.commits[m[1]]) : json({ message: "Not Found" }, 404);
    }
    if ((m = /^git\/blobs\/([0-9a-f]{40})$/.exec(path))) {
      const text = fx.blobs[m[1]];
      if (text === undefined) return json({ message: "Not Found" }, 404);
      return json({ sha: m[1], encoding: "base64", content: Buffer.from(text).toString("base64").replace(/(.{60})/g, "$1\n") });
    }
    if (path === "contents/.github/workflows") {
      const list = fx.contents[q.get("ref")];
      return list ? json(list) : json({ message: "Not Found" }, 404);
    }
    if (fx.pull && path === `pulls/${fx.pull.number}`) return json(fx.pull);
    if (fx.pull && path === `pulls/${fx.pull.number}/files`) return json(slice(fx.pullFiles));
    if ((m = /^compare\/([0-9a-f]{40})\.\.\.([0-9a-f]{40})$/.exec(path))) {
      if (!fx.compare || fx.compare.base !== m[1] || fx.compare.head !== m[2]) return json({ message: "Not Found" }, 404);
      return json(fx.compare);
    }
    if (path === "events") return json(slice(fx.events));
    if (path === "actions/runs") {
      // The fake lists every run of the fixture, whatever the query: the tool's own filter is tested.
      const runs = fx.runs.map((r) => runAt(r, r.run_attempt));
      return json({ total_count: runs.length, workflow_runs: slice(runs) });
    }
    if ((m = /^actions\/runs\/(\d+)\/attempts\/(\d+)(\/jobs)?$/.exec(path))) {
      const run = fx.runs.find((r) => String(r.id) === m[1]);
      if (!run || !run.attempts[m[2]]) return json({ message: "Not Found" }, 404);
      if (!m[3]) return json(runAt(run, m[2]));
      const jobs = run.attempts[m[2]].jobs;
      return json({ total_count: jobs.length, jobs: slice(jobs) });
    }
    if ((m = /^actions\/jobs\/(\d+)\/logs$/.exec(path))) {
      if (init.redirect !== "manual") violations.push("a log fetched without redirect: manual");
      const location = opts.logLocation ?? `https://${LOG_HOST}/logs/${m[1]}?sig=fixture`;
      return new Response(null, { status: 302, headers: { location } });
    }
    return json({ message: "Not Found" }, 404);
  }

  function git(args, input) {
    const key = args.join(" ");
    if (key === "config --get remote.origin.url") return `https://github.com/${REPO}.git\n`;
    if (key === "rev-parse origin/main:.github/ci/ci-verdict.mjs") return `${mainBlob}\n`;
    if (key === "show origin/main:CLAUDE.md") return claudeMd;
    if (key === "credential fill") {
      if (!String(input).includes("host=github.com")) throw new Error("credential fill without the host");
      return `protocol=https\nhost=github.com\nusername=x-access-token\npassword=${token}\n`;
    }
    throw new Error(`unexpected git ${key}`);
  }

  const deps = {
    fetch: fetchFake,
    git,
    env: opts.env ?? {},
    now: () => now,
    selfBytes,
    write: (s) => out.push(s),
  };
  return { deps, calls, violations, output: () => out.join("") };
}
