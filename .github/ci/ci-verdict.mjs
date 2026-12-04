// SPEC-027: the CI's verdict for one candidate, a push to main or a pull request.
//
//   node <main's copy of .github/ci/ci-verdict.mjs> push --sha <40-hex> [--before <40-hex>] [--json]
//   node <main's copy of .github/ci/ci-verdict.mjs> pr --number <n> [--json]
//
// It runs from the repository's root and judges only as main's copy (§1). It reads the workflows
// at the candidate, decides which GitHub must run (§3), reads every run and job of the candidate
// for its event (§2, §4), reads each job's log once every run has completed, and prints one state
// per workflow and a verdict (§5): ALL GREEN (exit 0), FAILURES (1), IN PROGRESS (2) or TOOL ERROR
// (3). Absence of evidence is never success. It imports Node's built-in modules alone, reads the
// API with GH_TOKEN or the git credential helper's token, never prints the token, never sends it
// outside api.github.com, and calls no endpoint that writes.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";

export const SELF_PATH = ".github/ci/ci-verdict.mjs";
/** §4's order of severity, worst first. NOT_APPLICABLE is a workflow's state with no run. */
export const SEVERITY = ["MISSING", "UNDETERMINED", "UNVERIFIED", "STALE", "MERGE_DIFFERS", "UNEXPECTED", "TIMED_OUT", "CANCELLED", "FAIL", "RERUN", "PENDING", "PASS"];
const BLOCKING = new Set(SEVERITY.filter((s) => s !== "PENDING" && s !== "PASS"));
const MISSING_AFTER_MS = 2 * 60_000;
const PUSH_FILE_LIMIT = 300;
const PULL_FILE_LIMIT = 3000;
const PUSH_COMMIT_LIMIT = 1000;
const SHA = /^[0-9a-f]{40}$/;

export class ToolError extends Error {}
export class YamlError extends Error {}

/** The git blob ID of a file's bytes. */
export function blobId(bytes) {
  return createHash("sha1").update(`blob ${bytes.length}\0`).update(bytes).digest("hex");
}

const worst = (states) => states.reduce((a, b) => (SEVERITY.indexOf(b) < SEVERITY.indexOf(a) ? b : a), "PASS");

// ---------------------------------------------------------------------------------------------
// A YAML reader for the shapes the workflows use: block mappings and sequences, flow sequences of
// scalars, `{}`, quoted and plain scalars on one line, block scalars, comments. Anything else
// (anchors, aliases, tags, multi-line flow or quoted scalars, duplicate keys, tabs in
// indentation) throws, and the tool reads the workflow as one it cannot parse (§3).

export function parseYaml(text) {
  const lines = String(text).replace(/\r\n?/g, "\n").split("\n").map((raw, k) => ({ raw, n: k + 1 }));
  let i = 0;
  const fail = (msg, at = i) => {
    throw new YamlError(`line ${lines[Math.min(at, lines.length - 1)]?.n ?? 0}: ${msg}`);
  };
  const significant = (raw) => !/^\s*$/.test(raw) && !/^\s*#/.test(raw);
  const indentOf = (k) => {
    const raw = lines[k].raw;
    const lead = /^[ \t]*/.exec(raw)[0];
    if (lead.includes("\t")) fail("a tab in indentation", k);
    return lead.length;
  };
  const next = () => {
    let j = i;
    while (j < lines.length && !significant(lines[j].raw)) j++;
    return j;
  };
  const isItem = (t) => t === "-" || t.startsWith("- ");

  function stripComment(s) {
    if (s.startsWith('"') || s.startsWith("'")) {
      const end = quotedEnd(s);
      if (end < 0) fail("a quoted scalar that does not close on its line");
      const rest = s.slice(end + 1);
      if (rest.trim() !== "" && !/^\s+#/.test(rest)) fail("content after a quoted scalar");
      return s.slice(0, end + 1);
    }
    const m = /(^|\s)#/.exec(s);
    return (m ? s.slice(0, m.index) : s).trimEnd();
  }

  function quotedEnd(s) {
    const q = s[0];
    for (let k = 1; k < s.length; k++) {
      if (q === '"' && s[k] === "\\") {
        k++;
        continue;
      }
      if (s[k] === q) {
        if (q === "'" && s[k + 1] === "'") {
          k++;
          continue;
        }
        return k;
      }
    }
    return -1;
  }

  function unquote(s) {
    if (s[0] === "'") return s.slice(1, -1).replaceAll("''", "'");
    const body = s.slice(1, -1);
    const esc = { n: "\n", t: "\t", '"': '"', "\\": "\\", "/": "/", r: "\r", "0": "\0", " ": " " };
    return body.replace(/\\(.)/g, (_, c) => {
      if (!(c in esc)) fail(`an escape \\${c} the reader does not implement`);
      return esc[c];
    });
  }

  /** `key: rest` or `key:`; null when the text is not a mapping entry. */
  function splitKey(t) {
    if (t.startsWith('"') || t.startsWith("'")) {
      const end = quotedEnd(t);
      if (end < 0) return null;
      const m = /^\s*:(\s|$)/.exec(t.slice(end + 1));
      if (!m) return null;
      return { key: unquote(t.slice(0, end + 1)), rest: t.slice(end + 1 + m[0].length).trimStart() };
    }
    if (/^[[{]/.test(t)) return null;
    const m = /:(\s|$)/.exec(t);
    if (!m) return null;
    const key = t.slice(0, m.index).trimEnd();
    if (key === "" || /\s#/.test(key)) return null;
    if (/^[?&*!|>%@`]/.test(key)) fail(`a key the reader does not implement: ${key}`);
    return { key, rest: t.slice(m.index + 1).trimStart() };
  }

  function scalar(s) {
    if (s === "" || s === "~" || s === "null") return null;
    return s;
  }

  function flowSequence(r) {
    if (!r.endsWith("]")) fail("a flow sequence that does not close on its line");
    const inner = r.slice(1, -1).trim();
    if (inner === "") return [];
    const items = [];
    let k = 0;
    while (k < inner.length) {
      while (inner[k] === " ") k++;
      let item;
      if (inner[k] === '"' || inner[k] === "'") {
        const end = quotedEnd(inner.slice(k));
        if (end < 0) fail("an unclosed quote in a flow sequence");
        item = unquote(inner.slice(k, k + end + 1));
        k += end + 1;
        while (inner[k] === " ") k++;
        if (k < inner.length && inner[k] !== ",") fail("content after a quoted item");
      } else {
        const comma = inner.indexOf(",", k);
        const raw = (comma < 0 ? inner.slice(k) : inner.slice(k, comma)).trim();
        if (/[[\]{}]|:(\s|$)|^[&*!]/.test(raw) || raw === "") fail("a flow item the reader does not implement");
        item = raw;
        k = comma < 0 ? inner.length : comma;
      }
      items.push(item);
      if (inner[k] === ",") k++;
    }
    return items;
  }

  function blockScalar(header, d) {
    if (!/^[|>]([+-]?[1-9]?|[1-9][+-])$/.test(header)) fail(`a block scalar header the reader does not implement: ${header}`);
    const out = [];
    let content = null;
    while (i < lines.length) {
      const raw = lines[i].raw;
      if (/^\s*$/.test(raw)) {
        out.push("");
        i++;
        continue;
      }
      const di = /^ */.exec(raw)[0].length;
      if (di <= d) break;
      if (content === null) content = di;
      if (di < content) fail("a block scalar line less indented than its first");
      out.push(raw.slice(content));
      i++;
    }
    let trailing = 0;
    while (out.length && out[out.length - 1] === "") {
      out.pop();
      trailing++;
    }
    if (out.length === 0) return "";
    let body;
    if (header[0] === "|") body = out.join("\n");
    else {
      // Folding: a line break between two lines of text becomes a space; a break followed by
      // empty lines is dropped and each empty line kept; breaks around more-indented lines stay.
      let k = 0;
      body = "";
      while (out[k] === "") {
        body += "\n";
        k++;
      }
      body += out[k++];
      while (k < out.length) {
        let empties = 0;
        while (out[k] === "") {
          empties++;
          k++;
        }
        const indented = /^[ \t]/.test(out[k - empties - 1]) || /^[ \t]/.test(out[k]);
        body += empties === 0 ? (indented ? "\n" : " ") : "\n".repeat(indented ? empties + 1 : empties);
        body += out[k++];
      }
    }
    if (header.includes("-")) return body;
    if (header.includes("+")) return `${body}\n${"\n".repeat(trailing)}`;
    return `${body}\n`;
  }

  /** The value after `key:` or `- `, whose line is already consumed; d is that line's indent. */
  function value(rest, d, inMapping) {
    const r = stripComment(rest);
    if (r === "") {
      const j = next();
      if (j < lines.length) {
        const dj = indentOf(j);
        const tj = lines[j].raw.slice(dj);
        if (dj > d) return node(dj);
        if (inMapping && dj === d && isItem(tj)) {
          i = j;
          return sequence(d);
        }
      }
      return null;
    }
    if (r[0] === "|" || r[0] === ">") return blockScalar(r, d);
    if (r[0] === "[") return flowSequence(r);
    if (r[0] === "{") {
      if (!/^\{\s*\}$/.test(r)) fail("a flow mapping the reader does not implement");
      return {};
    }
    if (r[0] === '"' || r[0] === "'") return unquote(r);
    if (/^[&*!%@`]/.test(r)) fail(`a construct the reader does not implement: ${r}`);
    let s = r;
    for (;;) {
      const j = next();
      if (j >= lines.length || indentOf(j) <= d) break;
      const cont = stripComment(lines[j].raw.trim());
      if (isItem(cont) || splitKey(cont)) fail("a mapping entry inside a plain scalar");
      s += ` ${cont}`;
      i = j + 1;
    }
    return scalar(s);
  }

  function mapping(d) {
    const obj = {};
    for (;;) {
      const j = next();
      if (j >= lines.length) break;
      const dj = indentOf(j);
      if (dj < d) break;
      if (dj > d) fail("unexpected indentation", j);
      const t = lines[j].raw.slice(d);
      if (isItem(t)) break;
      i = j;
      const kv = splitKey(t);
      if (!kv) fail(`expected a mapping entry: ${t}`);
      if (Object.hasOwn(obj, kv.key)) fail(`a duplicate key: ${kv.key}`);
      i++;
      obj[kv.key] = value(kv.rest, d, true);
    }
    return obj;
  }

  function sequence(d) {
    const arr = [];
    for (;;) {
      const j = next();
      if (j >= lines.length) break;
      const dj = indentOf(j);
      if (dj < d) break;
      if (dj > d) fail("unexpected indentation", j);
      const t = lines[j].raw.slice(d);
      if (!isItem(t)) break;
      i = j;
      const after = t.slice(1);
      const sp = /^ */.exec(after)[0].length;
      const rest = after.slice(sp);
      if (stripComment(rest) === "") {
        i++;
        arr.push(value("", d, false));
        continue;
      }
      if (isItem(rest)) fail("a sequence nested on one line");
      if (splitKey(rest)) {
        const col = d + 1 + sp;
        lines[i] = { raw: " ".repeat(col) + rest, n: lines[i].n };
        arr.push(mapping(col));
        continue;
      }
      i++;
      arr.push(value(rest, d, false));
    }
    return arr;
  }

  function node(d) {
    const t = lines[next()].raw.slice(d);
    i = next();
    return isItem(t) ? sequence(d) : mapping(d);
  }

  let j = next();
  if (j < lines.length && lines[j].raw === "---") {
    i = j + 1;
    j = next();
  }
  if (j >= lines.length) return null;
  const d = indentOf(j);
  if (d !== 0) fail("the document does not start at column 0", j);
  const doc = node(0);
  if (next() < lines.length) fail("content after the document", next());
  return doc;
}

// ---------------------------------------------------------------------------------------------
// §3: the path and branch filters, matched as GitHub's documentation states.

const UNSUPPORTED = /[?[\]+\\]/;

/** True when the pattern uses a construct the matcher does not implement. */
export function patternUnsupported(pattern) {
  return UNSUPPORTED.test(pattern.startsWith("!") ? pattern.slice(1) : pattern);
}

function globRegExp(body) {
  let re = "^";
  for (let k = 0; k < body.length; ) {
    if (body.startsWith("**/", k)) {
      re += "(?:.*/)?";
      k += 3;
    } else if (body.startsWith("**", k)) {
      re += ".*";
      k += 2;
    } else if (body[k] === "*") {
      re += "[^/]*";
      k++;
    } else {
      re += body[k].replace(/[.^$|(){}]/g, "\\$&");
      k++;
    }
  }
  return new RegExp(`${re}$`);
}

/**
 * Whether the ordered patterns include `name`: a pattern that matches includes it, a negated one
 * excludes it, the last that matches decides. Null when a pattern is unsupported.
 */
export function filterMatches(patterns, name) {
  let included = false;
  for (const p of patterns) {
    if (patternUnsupported(p)) return null;
    const negated = p.startsWith("!");
    if (globRegExp(negated ? p.slice(1) : p).test(name)) included = !negated;
  }
  return included;
}

const listOf = (v) => (typeof v === "string" ? [v] : Array.isArray(v) && v.length > 0 && v.every((s) => typeof s === "string") ? v : null);
const brief = (list, n = 5) => (list.length <= n ? list.join(", ") : `${list.slice(0, n).join(", ")} and ${list.length - n} more`);

/** The workflow's triggers as a mapping, or a string saying why it cannot be read. */
function triggersOf(doc) {
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) return "the workflow is not a mapping";
  const on = doc.on;
  if (typeof on === "string") return { [on]: null };
  if (Array.isArray(on) && on.every((e) => typeof e === "string")) return Object.fromEntries(on.map((e) => [e, null]));
  if (on && typeof on === "object" && !Array.isArray(on)) return on;
  return "its on: is not a trigger the reader implements";
}

/**
 * §3: whether GitHub must run a workflow for a candidate. ctx: { event: "push" | "pull_request",
 * ref: the pushed branch or the pull request's base, files: the changed files ({ filename,
 * previous_filename? }), atLimit: the diff reached the API's limits }. Returns { expected, reason }.
 */
export function decideWorkflow(text, ctx) {
  const unsure = (why) => ({ expected: true, reason: `not sure, so expected: ${why}` });
  let doc;
  try {
    doc = parseYaml(text);
  } catch (e) {
    return unsure(`the workflow cannot be parsed (${e.message})`);
  }
  const on = triggersOf(doc);
  if (typeof on === "string") return unsure(on);
  for (const t of ["pull_request_target", "workflow_run", "merge_group"]) {
    if (Object.hasOwn(on, t)) return unsure(`its ${t} trigger cannot be ruled out`);
  }
  if (!Object.hasOwn(on, ctx.event)) return { expected: false, reason: `no ${ctx.event} trigger` };
  const cfg = on[ctx.event];
  if (cfg === null) return { expected: true, reason: `a ${ctx.event} trigger without filters` };
  if (typeof cfg !== "object" || Array.isArray(cfg)) return unsure(`its ${ctx.event} trigger is not a mapping`);
  const allowed = ctx.event === "push" ? ["branches", "branches-ignore", "tags", "tags-ignore", "paths", "paths-ignore"] : ["branches", "branches-ignore", "paths", "paths-ignore"];
  for (const k of Object.keys(cfg)) if (!allowed.includes(k)) return unsure(`its ${ctx.event} trigger sets ${k}`);
  const has = (k) => Object.hasOwn(cfg, k);
  if (has("branches") && has("branches-ignore")) return unsure("it sets both branches and branches-ignore");
  if (ctx.event === "push" && !has("branches") && !has("branches-ignore") && (has("tags") || has("tags-ignore"))) {
    return { expected: false, reason: "a push trigger with tags and no branches" };
  }
  for (const k of ["branches", "branches-ignore"]) {
    if (!has(k)) continue;
    const ps = listOf(cfg[k]);
    if (!ps) return unsure(`its ${k} is not a list of patterns`);
    const m = filterMatches(ps, ctx.ref);
    if (m === null) return unsure(`a ${k} pattern uses a construct the matcher does not implement (${ps.join(", ")})`);
    if (k === "branches" && !m) return { expected: false, reason: `its branches filter excludes ${ctx.ref}` };
    if (k === "branches-ignore" && m) return { expected: false, reason: `its branches-ignore filter excludes ${ctx.ref}` };
  }
  if (has("paths") && has("paths-ignore")) return unsure("it sets both paths and paths-ignore");
  if (!has("paths") && !has("paths-ignore")) return { expected: true, reason: `a ${ctx.event} trigger without path filters` };
  const key = has("paths") ? "paths" : "paths-ignore";
  const ps = listOf(cfg[key]);
  if (!ps) return unsure(`its ${key} is not a list of patterns`);
  const bad = ps.find(patternUnsupported);
  if (bad) return unsure(`its ${key} pattern ${bad} uses a construct the matcher does not implement`);
  const names = ctx.files.flatMap((f) => (f.previous_filename ? [f.filename, f.previous_filename] : [f.filename]));
  if (key === "paths") {
    const hit = names.find((n) => filterMatches(ps, n));
    if (hit !== undefined) return { expected: true, reason: `${hit} meets its paths` };
  } else {
    const kept = names.find((n) => !filterMatches(ps, n));
    if (kept !== undefined) return { expected: true, reason: `${kept} is not in its paths-ignore` };
  }
  if (ctx.atLimit) return unsure(`the diff reached the API's limits, and the ${names.length} files read do not meet its ${key}`);
  const which = key === "paths" ? "none of the" : "every one of the";
  const verb = key === "paths" ? "meets its paths" : "is in its paths-ignore";
  return { expected: false, reason: `${which} ${names.length} changed files ${verb} (files: ${brief(names)}; patterns: ${ps.join(", ")})`, files: names, patterns: ps };
}

/** §4: the job names a run of the workflow must hold, or why they cannot be derived. */
export function requiredJobs(text) {
  let doc;
  try {
    doc = parseYaml(text);
  } catch (e) {
    return { undetermined: `the workflow cannot be parsed (${e.message})` };
  }
  const jobs = doc?.jobs;
  if (!jobs || typeof jobs !== "object" || Array.isArray(jobs) || Object.keys(jobs).length === 0) return { undetermined: "the workflow has no jobs mapping" };
  const names = [];
  for (const [id, job] of Object.entries(jobs)) {
    if (!job || typeof job !== "object" || Array.isArray(job)) return { undetermined: `job ${id} is not a mapping` };
    if (Object.hasOwn(job, "uses")) return { undetermined: `job ${id} calls a reusable workflow` };
    const name = job.name ?? id;
    if (typeof name !== "string") return { undetermined: `job ${id}'s name is not a string` };
    const matrix = job.strategy?.matrix;
    if (job.strategy !== undefined && (job.strategy === null || typeof job.strategy !== "object" || Array.isArray(job.strategy))) {
      return { undetermined: `job ${id}'s strategy is an expression` };
    }
    if (matrix === undefined) {
      if (name.includes("${{")) return { undetermined: `job ${id}'s name is an expression` };
      names.push(name);
      continue;
    }
    if (!matrix || typeof matrix !== "object" || Array.isArray(matrix)) return { undetermined: `job ${id}'s matrix cannot be read statically` };
    if (Object.hasOwn(matrix, "include") || Object.hasOwn(matrix, "exclude")) return { undetermined: `job ${id}'s matrix uses include or exclude` };
    const keys = Object.keys(matrix);
    if (keys.length === 0) return { undetermined: `job ${id}'s matrix has no key` };
    let combos = [[]];
    for (const k of keys) {
      const v = matrix[k];
      if (!Array.isArray(v) || v.length === 0 || !v.every((x) => typeof x === "string" && !x.includes("${{"))) return { undetermined: `job ${id}'s matrix ${k} cannot be read statically` };
      combos = combos.flatMap((c) => v.map((x) => [...c, x]));
    }
    // GitHub names a matrix job by its name with each ${{ matrix.<key> }} replaced, or, when the
    // name holds no expression, by its name followed by the combination's values.
    const expressions = [...name.matchAll(/\$\{\{\s*(.*?)\s*\}\}/g)];
    if (expressions.some((m) => !/^matrix\.[A-Za-z_][A-Za-z0-9_-]*$/.test(m[1]) || !keys.includes(m[1].slice(7)))) {
      return { undetermined: `job ${id}'s name holds an expression other than a matrix key` };
    }
    for (const c of combos) {
      names.push(expressions.length ? name.replace(/\$\{\{\s*matrix\.([A-Za-z0-9_-]+)\s*\}\}/g, (_, k) => c[keys.indexOf(k)]) : `${name} (${c.join(", ")})`);
    }
  }
  if (new Set(names).size !== names.length) return { undetermined: "two jobs share a name" };
  return { names };
}

/** §6: the budget table of CLAUDE.md's *CI monitoring*, as a map from workflow to minutes. */
export function parseBudgets(md) {
  const lines = String(md).replace(/\r\n?/g, "\n").split("\n");
  const h = lines.findIndex((l) => /^\|\s*Workflow\s*\|\s*Budget\s*\|\s*$/.test(l));
  if (h < 0) throw new ToolError("CLAUDE.md holds no budget table (| Workflow | Budget |)");
  if (!/^\|\s*:?-{3,}:?\s*\|\s*:?-{3,}:?\s*\|\s*$/.test(lines[h + 1] ?? "")) throw new ToolError("CLAUDE.md's budget table has no separator row");
  const budgets = new Map();
  for (let k = h + 2; k < lines.length && lines[k].startsWith("|"); k++) {
    const m = /^\|\s*([^|]+?)\s*\|\s*(\d+) min\s*\|\s*$/.exec(lines[k]);
    if (!m) throw new ToolError(`CLAUDE.md's budget table has a row it cannot read: ${lines[k]}`);
    for (const name of m[1].split(",").map((s) => s.trim())) {
      if (name === "" || budgets.has(name)) throw new ToolError(`CLAUDE.md's budget table names ${name || "an empty workflow"} twice or not at all`);
      budgets.set(name, Number(m[2]));
    }
  }
  if (budgets.size === 0) throw new ToolError("CLAUDE.md's budget table has no row");
  return budgets;
}

// ---------------------------------------------------------------------------------------------
// The API, read-only.

/** The API reader over a fetch function: json(path), log(jobId). The token goes to api.github.com alone. */
export function makeApi({ fetch, token, repo }) {
  const headers = { Authorization: `Bearer ${token}`, Accept: "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "cg-ci-verdict" };
  async function get(path) {
    try {
      return await fetch(`https://api.github.com/repos/${repo}/${path}`, { headers, redirect: "manual" });
    } catch (e) {
      throw new ToolError(`GET ${path}: ${e.message}`);
    }
  }
  async function failure(path, res) {
    let message = "";
    try {
      message = (await res.json()).message ?? "";
    } catch {}
    const remaining = res.headers.get("x-ratelimit-remaining");
    if ((res.status === 403 || res.status === 429) && (remaining === "0" || res.headers.get("retry-after") || /rate limit/i.test(message))) {
      const reset = Number(res.headers.get("x-ratelimit-reset"));
      return new ToolError(`GET ${path}: rate limit (HTTP ${res.status})${reset ? `, resets at ${new Date(reset * 1000).toISOString()}` : ""}`);
    }
    return new ToolError(`GET ${path}: HTTP ${res.status}${message ? ` (${message})` : ""}`);
  }
  async function json(path) {
    const res = await get(path);
    if (res.status !== 200) throw await failure(path, res);
    try {
      return await res.json();
    } catch (e) {
      throw new ToolError(`GET ${path}: a body that is not JSON (${e.message})`);
    }
  }
  /** A job's log, or null when GitHub no longer has it. */
  async function log(jobId) {
    const path = `actions/jobs/${jobId}/logs`;
    const res = await get(path);
    if (res.status === 404 || res.status === 410) return null;
    if (res.status === 200) return res.text();
    if (res.status !== 302 && res.status !== 301 && res.status !== 307) throw await failure(path, res);
    const location = res.headers.get("location");
    if (!location) throw new ToolError(`GET ${path}: a redirect without a location`);
    if (!location.startsWith("https://")) throw new ToolError(`GET ${path}: a redirect to a location that is not https`);
    let body;
    try {
      // The log host is reached without the token, and no further redirect is followed.
      body = await fetch(location, { redirect: "error" });
    } catch (e) {
      throw new ToolError(`GET ${path}'s location: ${e.message}`);
    }
    if (body.status === 404 || body.status === 410) return null;
    if (body.status !== 200) throw new ToolError(`GET ${path}'s location: HTTP ${body.status}`);
    return body.text();
  }
  return { json, log };
}

/** A paged list. A pull request's files stop at their limit (§3); runs and jobs past the cap are a tool error. */
async function paged(api, path, key, max) {
  const all = [];
  for (let page = 1; page <= max; page++) {
    const sep = path.includes("?") ? "&" : "?";
    const body = await api.json(`${path}${sep}per_page=100&page=${page}`);
    const items = key ? body[key] : body;
    if (!Array.isArray(items)) throw new ToolError(`GET ${path}: an unexpected shape`);
    all.push(...items);
    if (items.length < 100 || (key && typeof body.total_count === "number" && all.length >= body.total_count)) return all;
  }
  if (key) throw new ToolError(`GET ${path}: more than ${max * 100} ${key}, past the tool's cap`);
  return all;
}

/** The workflow files at a commit: [{ path, name, text }]. */
export async function readWorkflows(api, sha) {
  let listing;
  try {
    listing = await api.json(`contents/.github/workflows?ref=${sha}`);
  } catch (e) {
    if (/HTTP 404/.test(e.message)) return [];
    throw e;
  }
  if (!Array.isArray(listing)) throw new ToolError("contents/.github/workflows: an unexpected shape");
  const out = [];
  for (const e of listing) {
    if (e.type !== "file" || !/\.ya?ml$/.test(e.name)) continue;
    const blob = await api.json(`git/blobs/${e.sha}`);
    if (blob.encoding !== "base64") throw new ToolError(`git/blobs/${e.sha}: encoding ${blob.encoding}`);
    const text = Buffer.from(blob.content, "base64").toString("utf8");
    let name = e.path;
    try {
      const n = parseYaml(text)?.name;
      if (typeof n === "string" && n !== "") name = n;
    } catch {}
    out.push({ path: e.path, name, text });
  }
  return out;
}

/** A push's changed files, from the compare API; --before must be an ancestor of --sha. */
export async function pushFiles(api, before, sha) {
  const cmp = await api.json(`compare/${before}...${sha}`);
  if (cmp.status !== "ahead") throw new ToolError(`--before ${before} is not an ancestor of ${sha} (the compare API says ${cmp.status})`);
  const files = cmp.files ?? [];
  return { files, atLimit: files.length >= PUSH_FILE_LIMIT || cmp.total_commits > PUSH_COMMIT_LIMIT };
}

/** A pull request's changed files, the three-dot diff GitHub uses. */
export async function pullFiles(api, pull) {
  const files = await paged(api, `pulls/${pull.number}/files`, null, PULL_FILE_LIMIT / 100);
  return { files, atLimit: files.length >= PULL_FILE_LIMIT || pull.changed_files >= PULL_FILE_LIMIT };
}

/** Every run of a head SHA, at its latest attempt. */
export async function listRuns(api, sha) {
  return paged(api, `actions/runs?head_sha=${sha}`, "workflow_runs", 10);
}

async function findBefore(api, sha) {
  for (let page = 1; page <= 3; page++) {
    const events = await api.json(`events?per_page=100&page=${page}`);
    if (!Array.isArray(events)) throw new ToolError("events: an unexpected shape");
    const e = events.find((x) => x.type === "PushEvent" && x.payload?.ref === "refs/heads/main" && x.payload?.head === sha);
    if (e && SHA.test(e.payload.before ?? "")) return e.payload.before;
    if (events.length < 100) break;
  }
  throw new ToolError(`the repository's events hold no push of ${sha} to main; pass --before, main's tip before the push, from the CI ledger`);
}

// ---------------------------------------------------------------------------------------------
// §2, §4 and §5: the candidate's runs, its jobs, its logs and the verdict.

const runPath = (r) => String(r.path ?? "").replace(/@.*$/, "");
const byCreation = (a, b) => (a.created_at === b.created_at ? a.id - b.id : a.created_at < b.created_at ? -1 : 1);
const JOB_STATE = { success: "PASS", failure: "FAIL", cancelled: "CANCELLED", timed_out: "TIMED_OUT" };

function checkoutCommits(log) {
  const found = [];
  for (const m of log.matchAll(/\sfetch\s[^\n]*?\sorigin\s+\+([0-9a-f]{40}):(refs\/remotes\/\S+)/g)) found.push({ sha: m[1], ref: m[2] });
  return found;
}

/**
 * Judges one candidate. opts: { mode: "push", sha, before? } | { mode: "pr", number }.
 * ctx: { api, now (ms), budgets (Map), verifier (blob ID) }.
 */
export async function judge(opts, ctx) {
  const { api } = ctx;
  const now = ctx.now;
  const event = opts.mode === "push" ? "push" : "pull_request";
  const cand = { event, head: null, base: null, merge: null, tree: null, verifier: ctx.verifier };
  let files;
  let atLimit;
  let pull = null;
  let ref = "main";
  if (opts.mode === "push") {
    cand.head = opts.sha;
    cand.base = opts.before ?? (await findBefore(api, opts.sha));
    ({ files, atLimit } = await pushFiles(api, cand.base, opts.sha));
  } else {
    pull = await api.json(`pulls/${opts.number}`);
    if (!SHA.test(pull?.head?.sha ?? "")) throw new ToolError(`pulls/${opts.number}: no head commit`);
    cand.number = pull.number;
    cand.head = pull.head.sha;
    ref = pull.base.ref;
    const tip = await api.json("git/ref/heads/main");
    cand.base = tip.object.sha;
    ({ files, atLimit } = await pullFiles(api, pull));
  }
  const headCommit = await api.json(`git/commits/${cand.head}`);
  if (opts.mode === "push") cand.tree = headCommit.tree.sha;

  const workflows = (await readWorkflows(api, cand.head)).map((w) => ({ ...w, decision: decideWorkflow(w.text, { event, ref, files, atLimit }) }));
  const runs = await listRuns(api, cand.head);
  const own = runs.filter((r) =>
    opts.mode === "push"
      ? r.event === "push" && r.head_sha === cand.head && r.head_branch === "main"
      : r.event === "pull_request" && r.head_sha === cand.head && r.head_branch === pull.head.ref && (r.pull_requests ?? []).some((p) => p.number === pull.number),
  );
  const others = opts.mode === "push" ? runs.filter((r) => r.head_sha === cand.head && (r.event === "schedule" || r.event === "workflow_dispatch")) : [];
  const allComplete = [...own, ...others].every((r) => r.status === "completed");
  const firstCreated = own.length ? Math.min(...own.map((r) => Date.parse(r.created_at))) : null;

  const runsByPath = new Map();
  for (const r of own.sort(byCreation)) {
    if (!runsByPath.has(runPath(r))) runsByPath.set(runPath(r), []);
    runsByPath.get(runPath(r)).push(r);
  }
  const report = [];
  const counted = [];
  for (const w of workflows) {
    const wruns = runsByPath.get(w.path) ?? [];
    runsByPath.delete(w.path);
    const entry = { name: w.name, path: w.path, state: null, reason: "", url: null, jobs: [], earlier: [] };
    report.push(entry);
    if (!w.decision.expected) {
      if (wruns.length) {
        entry.state = "UNEXPECTED";
        entry.url = wruns.at(-1).html_url;
        entry.reason = `GitHub ran it, and the tool found it not applicable: ${w.decision.reason}`;
      } else {
        entry.state = "NOT_APPLICABLE";
        entry.reason = w.decision.reason;
      }
      continue;
    }
    if (!wruns.length) {
      const waiting = !allComplete || firstCreated === null || now - firstCreated < MISSING_AFTER_MS;
      entry.state = waiting ? "PENDING" : "MISSING";
      entry.reason = waiting ? `expected (${w.decision.reason}), no run yet` : `expected (${w.decision.reason}), and no run once every run of the candidate completed`;
      entry.since = firstCreated;
      continue;
    }
    const latestRun = wruns.at(-1);
    entry.url = latestRun.html_url;
    entry.since = Date.parse(latestRun.created_at);
    let failedBefore = false;
    let earlierPending = false;
    for (const r of wruns.slice(0, -1)) {
      entry.earlier.push({ run: r.id, attempt: r.run_attempt, status: r.status, conclusion: r.conclusion, url: r.html_url });
      if (r.status !== "completed") earlierPending = true;
      else if (r.conclusion !== "success") failedBefore = true;
    }
    for (let a = 1; a < latestRun.run_attempt; a++) {
      const at = await api.json(`actions/runs/${latestRun.id}/attempts/${a}`);
      entry.earlier.push({ run: latestRun.id, attempt: a, status: at.status, conclusion: at.conclusion, url: latestRun.html_url });
      if (at.status !== "completed" || at.conclusion !== "success") failedBefore = true;
    }
    const jobs = await paged(api, `actions/runs/${latestRun.id}/attempts/${latestRun.run_attempt}/jobs`, "jobs", 3);
    const req = requiredJobs(w.text);
    const states = [];
    if (req.undetermined) {
      states.push("UNDETERMINED");
      entry.reason = req.undetermined;
    } else {
      for (const name of req.names) {
        const found = jobs.filter((j) => j.name === name);
        let s;
        let why = "";
        if (found.length > 1) {
          s = "UNDETERMINED";
          why = "two jobs of the run have this name";
        } else if (found.length === 0) {
          s = latestRun.status === "completed" ? "FAIL" : "PENDING";
          why = latestRun.status === "completed" ? "absent from the run" : "not started";
        } else if (!found[0].conclusion) {
          s = "PENDING";
          why = found[0].status;
        } else {
          // A job is read by its conclusion, which GitHub sets when the job ends: its status can
          // lag (push 3d727f2's dependency-audit job reads in_progress with a conclusion and an end).
          s = JOB_STATE[found[0].conclusion] ?? "FAIL";
          if (s !== "PASS") why = `concluded ${found[0].conclusion}`;
        }
        entry.jobs.push({ name, id: found[0]?.id ?? null, state: s, reason: why, url: found[0]?.html_url ?? null });
        states.push(s);
      }
      for (const j of jobs) {
        if (req.names.includes(j.name)) continue;
        entry.jobs.push({ name: j.name, id: j.id, state: "UNDETERMINED", reason: "a job the workflow file does not hold", url: j.html_url });
        states.push("UNDETERMINED");
      }
    }
    let state = worst(states);
    if (state === "PASS" && latestRun.status === "completed" && latestRun.conclusion !== "success") {
      state = "FAIL";
      entry.reason = `the run concluded ${latestRun.conclusion}`;
    }
    if (state === "PASS" && failedBefore) {
      state = "RERUN";
      entry.reason = "a pass after a failed earlier attempt or run";
    }
    // §4: a run that is not completed is PENDING, unless a job already concluded red.
    if (earlierPending || latestRun.status !== "completed") state = worst([state, "PENDING"]);
    if (!entry.reason && state !== "PASS") entry.reason = entry.jobs.filter((j) => j.state !== "PASS").map((j) => `${j.name}: ${j.reason || j.state}`).join("; ");
    entry.state = state;
    counted.push({ entry, jobs });
  }
  for (const [path, wruns] of runsByPath) {
    const r = wruns.at(-1);
    report.push({ name: r.name ?? path, path, state: "UNEXPECTED", reason: "a run of a workflow the candidate's tree does not hold", url: r.html_url, jobs: [], earlier: [] });
  }
  const other = others.sort(byCreation).map((r) => ({
    name: r.name,
    path: runPath(r),
    event: r.event,
    state: r.status !== "completed" ? "PENDING" : r.conclusion === "success" ? "PASS" : "FAIL",
    reason: r.status !== "completed" ? r.status : r.conclusion === "success" ? "" : `the ${r.event} run concluded ${r.conclusion}`,
    url: r.html_url,
  }));

  // §2: the logs, read once every run of the candidate has completed.
  let logsRead = false;
  if (allComplete) {
    const merges = new Map();
    for (const { entry, jobs } of counted) {
      for (const j of jobs) {
        const text = await api.log(j.id);
        const mark = (why) => {
          entry.state = worst([entry.state, "UNVERIFIED"]);
          entry.reason = entry.reason ? `${entry.reason}; ${j.name}: ${why}` : `${j.name}: ${why}`;
        };
        if (text === null) {
          mark("its log is not available");
          continue;
        }
        const fetched = checkoutCommits(text);
        if (opts.mode === "push") {
          if (!fetched.some((f) => f.sha === cand.head && f.ref === "refs/remotes/origin/main")) mark(`its log has no checkout of ${cand.head}`);
          else if (fetched.some((f) => f.sha !== cand.head)) mark("its log checks out another commit too");
        } else {
          const ours = fetched.filter((f) => f.ref === `refs/remotes/pull/${pull.number}/merge`);
          if (ours.length === 0 || fetched.length !== ours.length || new Set(ours.map((f) => f.sha)).size !== 1) {
            mark(`its log has no single checkout of refs/pull/${pull.number}/merge`);
            continue;
          }
          if (!merges.has(ours[0].sha)) merges.set(ours[0].sha, new Set());
          merges.get(ours[0].sha).add(entry);
        }
      }
    }
    if (opts.mode === "pr" && merges.size > 1) {
      for (const entry of new Set([...merges.values()].flatMap((s) => [...s]))) {
        entry.state = worst([entry.state, "UNVERIFIED"]);
        entry.reason = `${entry.reason ? `${entry.reason}; ` : ""}the jobs name different merge commits (${[...merges.keys()].join(", ")})`;
      }
    } else if (opts.mode === "pr" && merges.size === 1) {
      cand.merge = [...merges.keys()][0];
      const merge = await api.json(`git/commits/${cand.merge}`);
      cand.tree = merge.tree.sha;
      const parents = merge.parents.map((p) => p.sha);
      let stale = null;
      if (!(parents.length === 2 && parents[0] === cand.base && parents[1] === cand.head)) {
        const tip = await api.json(`git/commits/${cand.base}`);
        const headParents = headCommit.parents.map((p) => p.sha);
        let series = false;
        if (parents[1] === cand.head && headParents.length === 1) {
          const parent = headParents[0] === cand.base ? tip : await api.json(`git/commits/${headParents[0]}`);
          series = parent.tree.sha === tip.tree.sha;
        }
        if (!series) stale = `the run tested a merge into ${parents[0]}, and main's tip is ${cand.base}`;
      }
      const differs = merge.tree.sha !== headCommit.tree.sha ? `the merge commit's tree ${merge.tree.sha} is not the head's ${headCommit.tree.sha}` : null;
      for (const entry of merges.get(cand.merge)) {
        if (stale) {
          entry.state = worst([entry.state, "STALE"]);
          entry.reason = `${entry.reason ? `${entry.reason}; ` : ""}${stale}`;
        }
        if (differs) {
          entry.state = worst([entry.state, "MERGE_DIFFERS"]);
          entry.reason = `${entry.reason ? `${entry.reason}; ` : ""}${differs}`;
        }
      }
    }
    logsRead = true;
  }

  // §5 and §6: the verdict, and each pending workflow's time against its budget.
  const largest = Math.max(...ctx.budgets.values());
  for (const entry of report) {
    if (entry.state !== "PENDING") {
      delete entry.since;
      continue;
    }
    const minutes = ctx.budgets.get(entry.name) ?? ctx.budgets.get(entry.path.replace(/^.*\/|\.ya?ml$/g, ""));
    entry.budget = minutes === undefined ? { minutes: largest, note: "no row in CLAUDE.md's budget table: the table's largest" } : { minutes, note: "" };
    entry.elapsed = entry.since ? Math.floor((now - entry.since) / 60_000) : null;
    delete entry.since;
  }
  const states = [...report.map((w) => w.state), ...other.map((o) => o.state)];
  let verdict;
  if (states.some((s) => BLOCKING.has(s))) verdict = "FAILURES";
  else if (states.includes("PENDING") || !allComplete || !logsRead) verdict = "IN PROGRESS";
  else verdict = "ALL GREEN";
  return { verdict, exit: { "ALL GREEN": 0, FAILURES: 1, "IN PROGRESS": 2 }[verdict], candidate: cand, workflows: report, other };
}

/** The human report, in CLAUDE.md's format. */
export function render(r) {
  if (r.verdict === "TOOL ERROR") return `Verdict: TOOL ERROR (${r.error})\n`;
  const c = r.candidate;
  const what = c.event === "push" ? "push" : `pull_request #${c.number}`;
  const lines = [`SHA ${c.head.slice(0, 7)} (${what}; head ${c.head}, base ${c.base}, merge ${c.merge ?? (c.event === "push" ? "none" : "not read yet")}, tree ${c.tree ?? "not read yet"}; verifier ${c.verifier})`];
  const row = (label, w) => {
    let state = w.state;
    if (state === "PENDING" && w.budget) {
      const over = w.elapsed !== null && w.elapsed > w.budget.minutes;
      state = w.elapsed === null ? `PENDING (no run yet, budget ${w.budget.minutes} min)` : `PENDING (${over ? "over budget, " : ""}${w.elapsed} of ${w.budget.minutes} min)`;
    }
    const detail = [w.url, w.state === "PASS" ? "" : w.reason, w.budget?.note].filter(Boolean).join("; ");
    lines.push(`  ${label} → ${state}${detail ? `     ${detail}` : ""}`);
    for (const e of w.earlier ?? []) lines.push(`      earlier: run ${e.run} attempt ${e.attempt}, ${e.status === "completed" ? e.conclusion : e.status}`);
  };
  for (const w of r.workflows) row(w.name, w);
  for (const o of r.other) row(`${o.name} (${o.event})`, o);
  lines.push(`Verdict: ${r.verdict}`);
  return `${lines.join("\n")}\n`;
}

// ---------------------------------------------------------------------------------------------
// The command line.

function parseArgs(argv) {
  const [mode, ...rest] = argv;
  if (mode !== "push" && mode !== "pr") throw new ToolError("usage: ci-verdict.mjs push --sha <40-hex> [--before <40-hex>] [--json] | pr --number <n> [--json]");
  const opts = { mode, json: false };
  const allowed = mode === "push" ? ["--sha", "--before"] : ["--number"];
  for (let k = 0; k < rest.length; k++) {
    const a = rest[k];
    if (a === "--json") {
      opts.json = true;
      continue;
    }
    if (!allowed.includes(a) || k + 1 >= rest.length) throw new ToolError(`unknown or incomplete argument ${a} for ${mode}`);
    const v = rest[++k];
    if (a === "--number") {
      if (!/^[1-9]\d*$/.test(v)) throw new ToolError(`--number ${v} is not a pull request number`);
      opts.number = Number(v);
    } else {
      if (!SHA.test(v)) throw new ToolError(`${a} ${v} is not a full 40-hex SHA`);
      opts[a.slice(2)] = v;
    }
  }
  if (mode === "push" && !opts.sha) throw new ToolError("push needs --sha");
  if (mode === "pr" && !opts.number) throw new ToolError("pr needs --number");
  return opts;
}

export function readRepo(git) {
  let url;
  try {
    url = git(["config", "--get", "remote.origin.url"]).trim();
  } catch {
    throw new ToolError("no remote origin: run the tool from the repository's root");
  }
  const m = /github\.com[:/]([^/\s]+)\/([^/\s]+?)(?:\.git)?\/?$/.exec(url);
  if (!m) throw new ToolError(`origin is not a GitHub repository: ${url}`);
  return `${m[1]}/${m[2]}`;
}

export function readToken(deps) {
  if (deps.env.GH_TOKEN) return deps.env.GH_TOKEN;
  let out = "";
  try {
    out = deps.git(["credential", "fill"], "protocol=https\nhost=github.com\n\n");
  } catch {}
  const m = /^password=(.+)$/m.exec(out);
  if (!m) throw new ToolError("no token: GH_TOKEN is unset and the git credential helper gave none");
  return m[1];
}

/** The tool's entry: returns the exit code. deps: { fetch, git(args, input), env, now(), selfBytes, write(text) }. */
export async function main(argv, deps) {
  let token = null;
  let json = argv.includes("--json");
  const emit = (text) => deps.write(token ? text.split(token).join("[token]") : text);
  const toolError = (message) => {
    emit(json ? `${JSON.stringify({ verdict: "TOOL ERROR", exit: 3, error: message }, null, 2)}\n` : render({ verdict: "TOOL ERROR", error: message }));
    return 3;
  };
  try {
    const opts = parseArgs(argv);
    json = opts.json;
    const verifier = blobId(deps.selfBytes);
    let mainBlob;
    try {
      mainBlob = deps.git(["rev-parse", `origin/main:${SELF_PATH}`]).trim();
    } catch {
      throw new ToolError(`origin/main holds no ${SELF_PATH}: run git fetch origin main first`);
    }
    if (mainBlob !== verifier) throw new ToolError(`not main's copy: this file's blob is ${verifier}, origin/main's ${SELF_PATH} is ${mainBlob}; run the copy git show origin/main:${SELF_PATH} prints`);
    let claudeMd;
    try {
      claudeMd = deps.git(["show", "origin/main:CLAUDE.md"]);
    } catch {
      throw new ToolError("origin/main holds no CLAUDE.md");
    }
    const budgets = parseBudgets(claudeMd);
    const repo = readRepo(deps.git);
    token = readToken(deps);
    const api = makeApi({ fetch: deps.fetch, token, repo });
    const report = await judge(opts, { api, now: deps.now(), budgets, verifier });
    emit(json ? `${JSON.stringify(report, null, 2)}\n` : render(report));
    return report.exit;
  } catch (e) {
    if (e instanceof ToolError) return toolError(e.message);
    return toolError(`an unexpected error: ${e?.message ?? e}`);
  }
}

export function defaultGit(args, input) {
  return execFileSync("git", args, { input, encoding: "utf8", stdio: ["pipe", "pipe", "pipe"], env: { ...process.env, GIT_TERMINAL_PROMPT: "0" } });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const self = fileURLToPath(import.meta.url);
  const code = await main(process.argv.slice(2), {
    fetch: globalThis.fetch,
    git: defaultGit,
    env: process.env,
    now: () => Date.now(),
    selfBytes: readFileSync(self),
    write: (s) => process.stdout.write(s),
  });
  process.exitCode = code;
}
