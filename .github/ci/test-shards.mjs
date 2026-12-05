#!/usr/bin/env node
// The shards of a Rust test target that runs its scenarios one at a time on a disposable runner.
//
//   run:  node .github/ci/test-shards.mjs run --manifest <file> --shard <k> --of <n> --index <i>
//           --evidence <file> -- <cargo test command, without its "--" and libtest options>
//   gate: node .github/ci/test-shards.mjs gate --manifest <file> --of <n> --dir <dir>
//           --needs <result> -- <the same command>
//
// `run` lists the target's tests (`-- --list`), checks that the manifest assigns each of them to
// exactly one shard and nothing else, then runs each scenario of shard k in a cargo invocation of
// its own (`-- --exact <name> --test-threads=1`) and records, for each, its exit code, libtest's
// summary and its time. Its evidence names the repository, commit, run and attempt it ran for, and
// is rewritten after each scenario, so a shard stopped midway leaves an incomplete record.
//
// `gate` reads every shard's evidence of this run and attempt and fails unless the shards' jobs
// all succeeded, each shard left exactly one complete record for this repository, commit, run,
// attempt, manifest and command, every shard listed the same tests, and each of those tests passed
// exactly once, in the shard the manifest assigns it to. Nothing but Node's own modules is used.
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

export const SCHEMA = "cg-test-shard/1";

export class ShardError extends Error {}

/** Reads and checks a manifest: { target, shards: [[name, ...], ...] }, each name once. */
export function readManifest(file) {
  let doc;
  try {
    doc = JSON.parse(readFileSync(file, "utf8"));
  } catch (e) {
    throw new ShardError(`the manifest ${file} cannot be read: ${e.message}`);
  }
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) throw new ShardError("the manifest is not an object");
  if (typeof doc.target !== "string" || !/^[A-Za-z0-9_]+$/.test(doc.target)) throw new ShardError("the manifest names no target");
  if (!Array.isArray(doc.shards) || doc.shards.length === 0) throw new ShardError("the manifest has no shards");
  const seen = new Map();
  doc.shards.forEach((shard, i) => {
    if (!Array.isArray(shard) || shard.length === 0) throw new ShardError(`the manifest's shard ${i + 1} is empty or not a list`);
    for (const name of shard) {
      if (typeof name !== "string" || !/^[A-Za-z0-9_:]+$/.test(name)) throw new ShardError(`the manifest's shard ${i + 1} holds a name that is not a test's: ${JSON.stringify(name)}`);
      if (seen.has(name)) throw new ShardError(`the manifest assigns ${name} twice (shards ${seen.get(name)} and ${i + 1})`);
      seen.set(name, i + 1);
    }
  });
  return { target: doc.target, shards: doc.shards, digest: digest(doc) };
}

/** The manifest's digest: SHA-256 of its target and shards, whatever the file's line endings. */
export function digest(doc) {
  return createHash("sha256").update(JSON.stringify({ target: doc.target, shards: doc.shards })).digest("hex");
}

/** The problems with a manifest against a target's inventory: absent, unassigned. */
export function partitionProblems(manifest, inventory) {
  const problems = [];
  const inv = new Set(inventory);
  if (inv.size !== inventory.length) problems.push("the inventory lists a test twice");
  const assigned = new Set(manifest.shards.flat());
  for (const name of assigned) if (!inv.has(name)) problems.push(`${name} is assigned but the target has no such test`);
  for (const name of inventory) if (!assigned.has(name)) problems.push(`${name} is a test of the target that no shard is assigned`);
  return problems;
}

/** The test names of libtest's `--list` output, or a ShardError for anything else in it. */
export function parseList(stdout) {
  const names = [];
  let declared = null;
  for (const raw of stdout.split(/\r?\n/)) {
    const line = raw.trimEnd();
    if (line === "") continue;
    let m = line.match(/^([A-Za-z0-9_:]+): test$/);
    if (m) {
      names.push(m[1]);
      continue;
    }
    m = line.match(/^(\d+) tests?, (\d+) benchmarks?$/);
    if (m && declared === null) {
      declared = { tests: Number(m[1]), benchmarks: Number(m[2]) };
      continue;
    }
    throw new ShardError(`the list holds a line that is not a test's: ${JSON.stringify(line)}`);
  }
  if (declared && (declared.tests !== names.length || declared.benchmarks !== 0)) {
    throw new ShardError(`the list declares ${declared.tests} tests and ${declared.benchmarks} benchmarks but names ${names.length} tests`);
  }
  if (names.length === 0) throw new ShardError("the list names no test");
  if (new Set(names).size !== names.length) throw new ShardError("the list names a test twice");
  return names;
}

const RESULT = /^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out/;

/** One scenario's invocation, judged from its exit code and stdout. */
export function judgeScenario(name, exit, stdout, inventorySize) {
  const lines = stdout.split(/\r?\n/).map((l) => l.trimEnd());
  const results = lines.filter((l) => l.startsWith("test result:"));
  const running = lines.filter((l) => /^running \d+ tests?$/.test(l));
  const starts = lines.filter((l) => /^test \S+ \.\.\./.test(l));
  const summary = results.length === 1 ? results[0] : null;
  const problems = [];
  if (exit !== 0) problems.push(`exit code ${exit}`);
  if (results.length !== 1) problems.push(`${results.length} "test result" lines, not one`);
  if (running.length !== 1 || running[0] !== "running 1 test" && running[0] !== "running 1 tests") problems.push(`it did not run exactly one test (${running.join(" | ") || "no running line"})`);
  const mine = starts.filter((l) => l.startsWith(`test ${name} ...`));
  if (mine.length !== 1) problems.push(`its output names ${name} ${mine.length} times, not once`);
  if (starts.length !== mine.length) problems.push(`its output names another test: ${starts.filter((l) => !l.startsWith(`test ${name} ...`)).join(" | ")}`);
  const m = summary?.match(RESULT);
  if (summary && !m) problems.push(`its summary cannot be read: ${summary}`);
  if (m) {
    const [, verdict, passed, failed, ignored, measured, filtered] = m;
    if (verdict !== "ok" || passed !== "1" || failed !== "0" || ignored !== "0" || measured !== "0") problems.push(`its summary is not one pass: ${summary}`);
    if (Number(filtered) !== inventorySize - 1) problems.push(`it filtered out ${filtered} tests, not ${inventorySize - 1}`);
  }
  return { status: problems.length ? "failed" : "passed", summary, problems };
}

function parseArgs(argv) {
  const sep = argv.indexOf("--");
  if (sep < 0 || sep === argv.length - 1) throw new ShardError("no command after --");
  const opts = {};
  const own = argv.slice(0, sep);
  for (let i = 0; i < own.length; i += 2) {
    if (!own[i].startsWith("--") || own[i + 1] === undefined) throw new ShardError(`cannot read the option ${own[i]}`);
    opts[own[i].slice(2)] = own[i + 1];
  }
  return { opts, command: argv.slice(sep + 1) };
}

/** cargo's options that select targets other than one `--test <name>`. */
const OTHER_TARGETS = ["--lib", "--bin", "--bins", "--tests", "--example", "--examples", "--bench", "--benches", "--all-targets", "--doc", "--workspace", "--all"];

/** The command must run the manifest's target alone: `--test <target>`, once, no other target, and no libtest options. */
export function commandProblems(command, target) {
  const problems = [];
  const at = command.reduce((a, c, i) => (c === "--test" || c.startsWith("--test=") ? [...a, i] : a), []);
  if (at.length !== 1 || command[at[0]] !== "--test" || command[at[0] + 1] !== target) problems.push(`the command does not run --test ${target} alone`);
  const others = command.filter((c) => OTHER_TARGETS.includes(c.split("=")[0]));
  if (others.length) problems.push(`the command selects other targets: ${others.join(" ")}`);
  if (command.includes("--")) problems.push("the command carries libtest options of its own");
  return problems;
}

/** Runs a command, its stdout copied to ours as it comes and kept; stderr passed through. */
const IO = {
  log: (m) => console.log(m),
  error: (m) => console.error(m),
  echo: (d) => process.stdout.write(d),
};

function execute(command, extra, echo = IO.echo) {
  return new Promise((resolve) => {
    const started = Date.now();
    const child = spawn(command[0], [...command.slice(1), "--", ...extra], { stdio: ["ignore", "pipe", "inherit"] });
    const chunks = [];
    child.stdout.on("data", (d) => {
      chunks.push(d);
      echo(d);
    });
    child.on("error", (e) => resolve({ exit: -1, stdout: `spawn failed: ${e.message}`, seconds: 0 }));
    child.on("close", (code, signal) => resolve({ exit: code ?? (signal ? `signal ${signal}` : -1), stdout: Buffer.concat(chunks).toString("utf8"), seconds: (Date.now() - started) / 1000 }));
  });
}

function identity(env) {
  return {
    repository: env.GITHUB_REPOSITORY ?? null,
    sha: env.GITHUB_SHA ?? null,
    ref: env.GITHUB_REF ?? null,
    workflow: env.GITHUB_WORKFLOW ?? null,
    run_id: env.GITHUB_RUN_ID ?? null,
    run_attempt: env.GITHUB_RUN_ATTEMPT ?? null,
    job: env.GITHUB_JOB ?? null,
  };
}

export async function run(argv, env = process.env, io = IO) {
  const exec = (command, extra) => execute(command, extra, io.echo);
  const { opts, command } = parseArgs(argv);
  for (const k of ["manifest", "shard", "of", "index", "evidence"]) if (opts[k] === undefined) throw new ShardError(`run needs --${k}`);
  const evidence = {
    schema: SCHEMA,
    ...identity(env),
    runner: { name: env.RUNNER_NAME ?? null, os: env.RUNNER_OS ?? null, image: env.ImageOS ?? null, image_version: env.ImageVersion ?? null },
    shard: Number(opts.shard),
    of: Number(opts.of),
    target: null,
    manifest_digest: null,
    command,
    inventory: null,
    assigned: null,
    results: [],
    complete: false,
    error: null,
  };
  const save = () => writeFileSync(opts.evidence, `${JSON.stringify(evidence, null, 1)}\n`);
  const fail = (message) => {
    evidence.error = message;
    save();
    io.error(`test-shards: ${message}`);
    return 1;
  };
  save();
  let manifest;
  try {
    manifest = readManifest(opts.manifest);
  } catch (e) {
    return fail(e.message);
  }
  evidence.target = manifest.target;
  evidence.manifest_digest = manifest.digest;
  const n = manifest.shards.length;
  const k = evidence.shard;
  if (!Number.isInteger(evidence.of) || evidence.of !== n) return fail(`the job runs ${opts.of} shards and the manifest has ${n}`);
  if (!Number.isInteger(k) || k < 1 || k > n) return fail(`shard ${opts.shard} is not one of 1 to ${n}`);
  if (Number(opts.index) !== k - 1) return fail(`the job's matrix index ${opts.index} is not shard ${k}'s`);
  const bad = commandProblems(command, manifest.target);
  if (bad.length) return fail(bad.join("; "));
  io.log(`test-shards: listing ${manifest.target}`);
  const list = await exec(command, ["--list"]);
  if (list.exit !== 0) return fail(`the list exited ${list.exit}`);
  try {
    evidence.inventory = parseList(list.stdout);
  } catch (e) {
    return fail(e.message);
  }
  const problems = partitionProblems(manifest, evidence.inventory);
  if (problems.length) return fail(`the manifest does not partition the target's tests: ${problems.join("; ")}`);
  evidence.assigned = manifest.shards[k - 1];
  save();
  for (const name of evidence.assigned) {
    io.log(`test-shards: shard ${k} of ${n}: ${name}`);
    const r = await exec(command, ["--exact", name, "--test-threads=1"]);
    const j = judgeScenario(name, r.exit, r.stdout, evidence.inventory.length);
    evidence.results.push({ name, exit: r.exit, seconds: r.seconds, status: j.status, summary: j.summary, problems: j.problems });
    save();
    io.log(`test-shards: ${name}: ${j.status} in ${r.seconds.toFixed(1)} s${j.problems.length ? ` (${j.problems.join("; ")})` : ""}`);
  }
  evidence.complete = true;
  save();
  const failed = evidence.results.filter((r) => r.status !== "passed");
  io.log(`test-shards: shard ${k} of ${n}: ${evidence.results.length - failed.length} passed, ${failed.length} failed, of ${evidence.inventory.length} tests in the target`);
  return failed.length ? 1 : 0;
}

function evidenceFiles(dir) {
  const out = [];
  const walk = (d) => {
    for (const e of readdirSync(d)) {
      const p = join(d, e);
      if (statSync(p).isDirectory()) walk(p);
      else out.push(p);
    }
  };
  walk(dir);
  return out.sort();
}

const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

/** The gate's problems, given the manifest, the shards' needs result and their evidence files. */
export function gateProblems({ manifest, of, needs, files, command, env }) {
  const problems = [];
  const id = identity(env);
  if (needs !== "success") problems.push(`the shards' jobs concluded ${needs}, not success`);
  if (of !== manifest.shards.length) problems.push(`the gate expects ${of} shards and the manifest has ${manifest.shards.length}`);
  for (const k of ["repository", "sha", "run_id", "run_attempt"]) if (!id[k]) problems.push(`the gate's own ${k} is not known`);
  const byShard = new Map();
  for (const f of files) {
    let e;
    try {
      e = JSON.parse(readFileSync(f, "utf8"));
    } catch (err) {
      problems.push(`${f} is not evidence: ${err.message}`);
      continue;
    }
    if (e?.schema !== SCHEMA) {
      problems.push(`${f} is not evidence of ${SCHEMA}`);
      continue;
    }
    if (!Number.isInteger(e.shard) || e.shard < 1 || e.shard > of) {
      problems.push(`${f} is for shard ${e.shard}, not one of 1 to ${of}`);
      continue;
    }
    if (byShard.has(e.shard)) {
      problems.push(`shard ${e.shard} left two records (${byShard.get(e.shard).file} and ${f})`);
      continue;
    }
    byShard.set(e.shard, { file: f, e });
  }
  const inventories = [];
  for (let k = 1; k <= of; k++) {
    const rec = byShard.get(k);
    if (!rec) {
      problems.push(`shard ${k} left no record for this run and attempt`);
      continue;
    }
    const { e } = rec;
    const p = (why) => problems.push(`shard ${k}: ${why}`);
    for (const key of ["repository", "sha", "run_id", "run_attempt", "workflow"]) if (e[key] !== id[key]) p(`its ${key} is ${e[key]}, not ${id[key]}`);
    if (e.of !== of) p(`it ran as one of ${e.of} shards, not ${of}`);
    if (e.target !== manifest.target) p(`its target is ${e.target}, not ${manifest.target}`);
    if (e.manifest_digest !== manifest.digest) p("it ran another manifest");
    if (!same(e.command, command)) p(`it ran another command: ${JSON.stringify(e.command)}`);
    if (e.error) p(`it stopped: ${e.error}`);
    if (e.complete !== true) p(`it did not finish: ${Array.isArray(e.results) ? e.results.length : 0} of ${manifest.shards[k - 1].length} scenarios recorded`);
    if (!Array.isArray(e.inventory)) {
      p("it listed no inventory");
      continue;
    }
    inventories.push({ k, inventory: e.inventory });
    if (!same(e.assigned, manifest.shards[k - 1])) p("its assigned scenarios are not the manifest's");
    const results = Array.isArray(e.results) ? e.results : [];
    const names = results.map((r) => r?.name);
    if (!same(names, manifest.shards[k - 1]) && e.complete === true) p(`it recorded ${JSON.stringify(names)}, not its assigned scenarios in order`);
    for (const r of results) {
      if (r?.status !== "passed" || r.exit !== 0) p(`${r?.name}: ${r?.status}, exit ${r?.exit}${r?.problems?.length ? ` (${r.problems.join("; ")})` : ""}`);
      else if (!RESULT.test(r.summary ?? "") || !/ok\. 1 passed; 0 failed; 0 ignored; 0 measured; /.test(r.summary)) p(`${r.name}: its summary is not one pass: ${r.summary}`);
      else if (Number(r.summary.match(RESULT)[6]) !== e.inventory.length - 1) p(`${r.name}: it did not run alone among the target's ${e.inventory.length} tests`);
    }
  }
  if (inventories.length) {
    const first = [...inventories[0].inventory].sort();
    for (const { k, inventory } of inventories.slice(1)) if (!same([...inventory].sort(), first)) problems.push(`shard ${k} listed other tests than shard ${inventories[0].k}`);
    for (const pr of partitionProblems(manifest, inventories[0].inventory)) problems.push(pr);
    const passed = new Map();
    for (const rec of byShard.values()) for (const r of rec.e.results ?? []) if (r?.status === "passed") passed.set(r.name, (passed.get(r.name) ?? 0) + 1);
    for (const name of first) if ((passed.get(name) ?? 0) !== 1) problems.push(`${name} passed ${passed.get(name) ?? 0} times across the shards, not once`);
    for (const name of passed.keys()) if (!first.includes(name)) problems.push(`${name} passed, and it is not a test of the target`);
  }
  return { problems, byShard };
}

export function gate(argv, env = process.env, io = IO) {
  const { opts, command } = parseArgs(argv);
  for (const k of ["manifest", "of", "dir", "needs"]) if (opts[k] === undefined) throw new ShardError(`gate needs --${k}`);
  const manifest = readManifest(opts.manifest);
  let files = [];
  try {
    files = evidenceFiles(opts.dir);
  } catch {
    files = [];
  }
  const of = Number(opts.of);
  const { problems, byShard } = gateProblems({ manifest, of, needs: opts.needs, files, command, env });
  for (const k of [...byShard.keys()].sort((a, b) => a - b)) {
    const { e } = byShard.get(k);
    const total = (e.results ?? []).reduce((a, r) => a + (r?.seconds ?? 0), 0);
    io.log(`shard ${k} of ${of} (runner ${e.runner?.name}, ${e.runner?.image} ${e.runner?.image_version}): ${(e.results ?? []).length} scenarios, ${total.toFixed(0)} s`);
    for (const r of e.results ?? []) io.log(`  ${String(r?.status).padEnd(6)} ${String((r?.seconds ?? 0).toFixed(1)).padStart(7)} s  ${r?.name}`);
  }
  if (problems.length) {
    for (const p of problems) io.error(`gate: ${p}`);
    io.error(`gate: FAILED, ${problems.length} problems`);
    return 1;
  }
  const count = [...byShard.values()].reduce((a, r) => a + r.e.results.length, 0);
  io.log(`gate: ${manifest.target}: each of its ${count} tests passed exactly once across ${of} shards, for ${env.GITHUB_SHA} (run ${env.GITHUB_RUN_ID}, attempt ${env.GITHUB_RUN_ATTEMPT})`);
  return 0;
}

const invoked = process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href;
if (invoked) {
  const [mode, ...rest] = process.argv.slice(2);
  try {
    if (mode === "run") process.exitCode = await run(rest);
    else if (mode === "gate") process.exitCode = gate(rest);
    else throw new ShardError("usage: test-shards.mjs run|gate ... -- <command>");
  } catch (e) {
    console.error(`test-shards: ${e instanceof ShardError ? e.message : e.stack}`);
    process.exitCode = 2;
  }
}
