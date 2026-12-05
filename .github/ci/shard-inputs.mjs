#!/usr/bin/env node
// Probe only (layout B of the bundle shards' A/B): the installers one job builds and the shards
// of the same run and attempt download.
//   pack:   node shard-inputs.mjs pack --root <dir> --out <file> <relative path>...
//   verify: node shard-inputs.mjs verify --root <dir> --record <file>
// pack records each file's SHA-256 with the repository, commit, run, attempt and job; verify
// refuses a record of another repository, commit, run or attempt, a file missing, changed or
// added, and anything outside the record under <root>.
import { createHash } from "node:crypto";
import { readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { join, relative, sep } from "node:path";

const SCHEMA = "cg-shard-inputs/1";
const env = process.env;
const id = () => ({ repository: env.GITHUB_REPOSITORY, sha: env.GITHUB_SHA, run_id: env.GITHUB_RUN_ID, run_attempt: env.GITHUB_RUN_ATTEMPT });
const sha256 = (f) => createHash("sha256").update(readFileSync(f)).digest("hex");
const norm = (p) => p.split(sep).join("/");

function walk(root) {
  const out = [];
  const go = (d) => {
    for (const e of readdirSync(d)) {
      const p = join(d, e);
      if (statSync(p).isDirectory()) go(p);
      else out.push(norm(relative(root, p)));
    }
  };
  go(root);
  return out.sort();
}

const [mode, ...rest] = process.argv.slice(2);
const opt = (k) => {
  const i = rest.indexOf(`--${k}`);
  return i >= 0 ? rest[i + 1] : undefined;
};
const root = opt("root");
if (mode === "pack") {
  const out = opt("out");
  const dirs = rest.filter((a, i) => !a.startsWith("--") && !rest[i - 1]?.startsWith("--"));
  const files = {};
  for (const d of dirs) for (const f of walk(join(root, d))) files[`${d}/${f}`] = sha256(join(root, d, f));
  const record = { schema: SCHEMA, ...id(), job: env.GITHUB_JOB, files };
  writeFileSync(out, `${JSON.stringify(record, null, 1)}\n`);
  for (const [f, h] of Object.entries(files)) console.log(`${h}  ${f}`);
  console.log(`shard-inputs: ${Object.keys(files).length} files recorded for ${record.sha}, run ${record.run_id}, attempt ${record.run_attempt}`);
} else if (mode === "verify") {
  const record = JSON.parse(readFileSync(opt("record"), "utf8"));
  const problems = [];
  if (record.schema !== SCHEMA) problems.push("the record is not of " + SCHEMA);
  const me = id();
  for (const k of Object.keys(me)) if (!me[k] || record[k] !== me[k]) problems.push(`the record's ${k} is ${record[k]}, not ${me[k]}`);
  const present = walk(root);
  const expected = Object.keys(record.files ?? {}).sort();
  if (expected.length === 0) problems.push("the record names no file");
  for (const f of expected) {
    if (!present.includes(f)) problems.push(`${f} is missing`);
    else if (sha256(join(root, f)) !== record.files[f]) problems.push(`${f} is not the file built`);
  }
  for (const f of present) if (!expected.includes(f)) problems.push(`${f} was not built by the run's build job`);
  if (problems.length) {
    for (const p of problems) console.error(`shard-inputs: ${p}`);
    process.exit(1);
  }
  console.log(`shard-inputs: ${expected.length} files verified against the build job's record (${record.job}, run ${record.run_id}, attempt ${record.run_attempt}, ${record.sha})`);
} else {
  console.error("usage: shard-inputs.mjs pack|verify ...");
  process.exit(2);
}
