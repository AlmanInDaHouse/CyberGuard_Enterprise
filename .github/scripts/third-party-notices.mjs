#!/usr/bin/env node
// SPEC-023 §Data contracts §2, its Amendment 2026-10-26, item 2 (debt #129): an image's
// THIRD-PARTY-NOTICES. It names each Node package the image adds to its base image, each
// package directory of the node_modules the image ships and, with --pnpm, the packages of
// `pnpm licenses list --prod --json` (the dashboard's production dependencies, whose code
// its compiled bundles carry); for each, its name, version, declared licence, author and
// repository, and the text of each licence or notice file the published package holds. A
// package that holds none is named so, and the standard text of its declared licence follows
// once, from .github/scripts/licence-texts/. It fails, naming each package, when a package
// has neither a licence file nor a declared licence whose text that directory holds, or when
// its files are not where --sources says.
//
//   node third-party-notices.mjs --image <name> --base <reference@digest> --base-software <text>
//     --out <file> [--modules <node_modules>] [--sources <node_modules>] [--pnpm <file>]
//     [--vendored <table.json>]
//
// --modules is the node_modules the image ships. --sources, when given, is where each of its
// packages' published files are read instead, at the same path below it (the dashboard's
// standalone tree keeps a package's code and manifest, not its licence files: its packages
// are read from the build's own node_modules).
//
// SPEC-029 §Data contracts §3 (debt #130): with --vendored <table>, the packages the image's
// copy of a package vendors under one of its directories (next's dist/compiled, read where
// --sources says next's files are) are named each by its directory, against that reviewed
// table: .github/scripts/vendored-licences.json, which names the package's version it was
// reviewed for, the vendored packages that hold neither a licence file nor a declared licence,
// the sources of those under MPL, and the files under licences of their own (fonts), whose
// name table must state what the table records. A Node package under MPL names its own
// published source. Every licence or notice file is read as UTF-8, its line endings made LF; one
// that is not UTF-8 fails the build.
import { existsSync, readdirSync, readFileSync, realpathSync, statSync, writeFileSync } from "node:fs";
import { basename, dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const TEXTS = join(dirname(fileURLToPath(import.meta.url)), "licence-texts");
const NL = String.fromCharCode(10);
const RULE = "=".repeat(78);

/** A licence or notice file's text: UTF-8, a leading byte order mark dropped, line endings LF. */
export function licenceText(bytes, what) {
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new Error(`${what} is not valid UTF-8`);
  }
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
  return text.replace(/\r\n?/g, NL);
}

/** Whether a licence expression names the Mozilla Public License, or a licence file's text does anywhere. */
const isMpl = (ids, texts) => ids.some((id) => /^MPL-/.test(id)) || texts.some((t) => /Mozilla Public License/i.test(t));

/** A package as the npm registry publishes it. */
const npmTarball = (name, version) => `https://registry.npmjs.org/${name}/-/${name.slice(name.lastIndexOf("/") + 1)}-${version}.tgz`;

/** A licence or notice file's name: one that names a licence, copying, a notice or a
 *  copyright anywhere (LICENSE, LICENSE-MIT, MIT.LICENSE, COPYING, NOTICE, CopyrightNotice.txt,
 *  ThirdPartyNoticeText.txt). */
const LICENCE_FILE = /licen[cs]e|copying|notice|copyright/i;
/** Code, styles and media that the name pattern would otherwise match (`license.js`). */
const CODE =
  /\.(c|m)?[jt]sx?$|\.(json|map|node|css|scss|less|html?|sh|py|rb|go|rs|c|h|cc|cpp|hpp|wasm|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|otf|eot|gz|tgz|zip|flow|snap)$/i;

/** The package directories below a node_modules: `<name>` and `@scope/<name>`, recursively
 *  through pnpm's `.pnpm/<id>/node_modules`, each once by its real path. */
export function packageDirs(modules) {
  const seen = new Set();
  const out = [];
  const visitModules = (dir) => {
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      if (e.name === ".bin") continue;
      const path = join(dir, e.name);
      if (e.name === ".pnpm") {
        for (const id of safeList(path)) visitModules(join(path, id, "node_modules"));
        continue;
      }
      if (e.name.startsWith("@")) {
        for (const child of safeList(path)) visitPackage(join(path, child));
        continue;
      }
      visitPackage(path);
    }
  };
  const visitPackage = (path) => {
    let real;
    try {
      real = realpathSync(path);
      if (!statSync(real).isDirectory()) return;
    } catch {
      return; // a dangling link
    }
    if (seen.has(real)) return;
    seen.add(real);
    let manifest;
    try {
      manifest = JSON.parse(readFileSync(join(real, "package.json"), "utf8"));
    } catch {
      return; // not a package
    }
    if (typeof manifest.name !== "string") return; // a manifest that names no package
    out.push({ path, manifest });
    visitModules(join(real, "node_modules"));
  };
  visitModules(modules);
  return out;
}

function safeList(dir) {
  try {
    return readdirSync(dir);
  } catch {
    return [];
  }
}

/** The licence and notice files a package holds, at any depth, its own node_modules aside. */
export function licenceFiles(pkgDir) {
  const out = [];
  const walk = (dir) => {
    for (const e of safeList(dir).sort()) {
      const path = join(dir, e);
      let st;
      try {
        st = statSync(path);
      } catch {
        continue;
      }
      if (st.isDirectory()) {
        if (e !== "node_modules") walk(path);
      } else if (LICENCE_FILE.test(e) && !CODE.test(e)) {
        out.push(path);
      }
    }
  };
  walk(pkgDir);
  return out;
}

function licenceOf(manifest) {
  if (typeof manifest.license === "string") return manifest.license;
  if (manifest.license && typeof manifest.license.type === "string") return manifest.license.type;
  if (Array.isArray(manifest.licenses)) {
    const types = manifest.licenses.map((l) => (typeof l === "string" ? l : l?.type)).filter(Boolean);
    if (types.length > 0) return types.length === 1 ? types[0] : `(${types.join(" OR ")})`;
  }
  return null;
}

function personOf(p) {
  if (!p) return null;
  if (typeof p === "string") return p;
  return [p.name, p.email && `<${p.email}>`, p.url && `(${p.url})`].filter(Boolean).join(" ") || null;
}

function repositoryOf(manifest) {
  const r = manifest.repository;
  if (typeof r === "string") return r;
  if (r && typeof r.url === "string") return r.url;
  return null;
}

/** The SPDX identifiers of an expression, its operators and parentheses aside. */
function licenceIds(expression) {
  return (expression.match(/[^\s()]+/g) ?? []).filter((t) => !["AND", "OR", "WITH"].includes(t));
}

const byBytes = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const isLicenceFile = (name) => LICENCE_FILE.test(name) && !CODE.test(name);
/** The files a vendored package may ship under a licence of its own: fonts, each in the reviewed table. */
const FONT = /\.(ttf|otf|woff2?|eot)$/i;

/**
 * A TrueType or OpenType font's name table, as { [nameId]: text }: each name from the Windows
 * Unicode record in English (United States), else another Windows Unicode one, else a Unicode one,
 * else a Macintosh Roman one. It refuses a file that is not such a font (WOFF among them).
 */
export function fontNames(bytes) {
  const buf = Buffer.from(bytes);
  const version = buf.length >= 12 ? buf.readUInt32BE(0) : 0;
  if (![0x00010000, 0x4f54544f, 0x74727565].includes(version)) throw new Error("not a TrueType or OpenType font");
  let offset = -1;
  let length = 0;
  for (let i = 0; i < buf.readUInt16BE(4); i++) {
    const r = 12 + 16 * i;
    if (r + 16 > buf.length) throw new Error("its table directory is cut short");
    if (buf.toString("latin1", r, r + 4) === "name") {
      offset = buf.readUInt32BE(r + 8);
      length = buf.readUInt32BE(r + 12);
    }
  }
  if (offset < 0 || length < 6 || offset + length > buf.length) throw new Error("no name table it can read");
  const count = buf.readUInt16BE(offset + 2);
  const strings = offset + buf.readUInt16BE(offset + 4);
  if (6 + 12 * count > length) throw new Error("its name table is cut short");
  const utf16 = (b) => {
    if (b.length % 2 !== 0) throw new Error("its name table holds a name of odd length");
    return Buffer.from(b).swap16().toString("utf16le");
  };
  const best = new Map();
  for (let i = 0; i < count; i++) {
    const r = offset + 6 + 12 * i;
    const [platform, encoding, language, id, size, at] = [0, 2, 4, 6, 8, 10].map((o) => buf.readUInt16BE(r + o));
    if (strings + at + size > offset + length) throw new Error("its name table is cut short");
    const raw = buf.subarray(strings + at, strings + at + size);
    let rank;
    if (platform === 3 && (encoding === 1 || encoding === 10)) rank = language === 0x409 ? 0 : 1;
    else if (platform === 0) rank = 2;
    else if (platform === 1 && encoding === 0) rank = 3;
    else continue;
    if (best.has(id) && best.get(id).rank <= rank) continue;
    best.set(id, { rank, text: rank === 3 ? raw.toString("latin1") : utf16(raw) });
  }
  return Object.fromEntries([...best].map(([id, { text }]) => [id, text]));
}

/** A font's name-table licence fields, as the errors give them: `13: <value>, 14: <value>`. */
const nameFields = (keys, value) => keys.map((k) => `${k}: ${JSON.stringify(value(k) ?? null)}`).join(", ");

/**
 * The packages vendored under `root`, a package's directory such as next's dist/compiled, as
 * SPEC-029 §Data contracts §3 names them, against the reviewed `table`; `of` is the vendoring
 * package's name and version, `texts` the standard texts held. Each entry is a directory below
 * `root` whose package.json names a package, or that holds a licence file and no package.json:
 * its name, version, declared licence, author and copyright as its package.json states them,
 * the texts of its licence and notice files and of those of each directory that is part of it
 * (a package.json naming no package and no licence), the fonts it holds under licences of their
 * own, and the standard texts it needs; with no licence file and no declared licence, the
 * table's upstream, licence and copyright; under MPL, the table's source. Returns
 * { entries, errors }; any error fails the build.
 */
export function vendoredPackages(root, table, texts, of) {
  if (table.package !== of.name || table.version !== of.version) {
    return { entries: [], errors: [`the reviewed table is ${table.package} ${table.version}'s, not ${of.name} ${of.version}'s`] };
  }
  const errors = [];
  const where = (rel) => `${table.directory}/${rel}`;
  const dirs = new Map();
  const visit = (abs, rel) => {
    const kids = readdirSync(abs, { withFileTypes: true }).sort((a, b) => byBytes(a.name, b.name));
    const files = [];
    for (const e of kids) {
      const child = rel ? `${rel}/${e.name}` : e.name;
      if (e.isSymbolicLink()) errors.push(`${where(child)}: a symbolic link`);
      else if (e.isFile()) files.push(e.name);
    }
    dirs.set(rel, { abs, rel, files, type: "plain" });
    for (const e of kids) if (e.isDirectory() && !e.isSymbolicLink()) visit(join(abs, e.name), rel ? `${rel}/${e.name}` : e.name);
  };
  visit(root, "");
  for (const d of dirs.values()) {
    if (d.rel === "") continue;
    if (!d.files.includes("package.json")) {
      if (d.files.some(isLicenceFile)) d.type = "entry";
      continue;
    }
    let manifest;
    try {
      manifest = JSON.parse(readFileSync(join(d.abs, "package.json"), "utf8"));
    } catch {
      errors.push(`${where(d.rel)}: its package.json is not JSON`);
      continue;
    }
    if (manifest === null || typeof manifest !== "object" || Array.isArray(manifest)) {
      errors.push(`${where(d.rel)}: its package.json is not a JSON object`);
    } else if (typeof manifest.name === "string") {
      d.type = "entry";
      d.manifest = manifest;
    } else if (licenceOf(manifest) === null) {
      d.type = "part";
    } else {
      errors.push(`${where(d.rel)}: its package.json names no package but a licence`);
    }
  }
  // The entry that holds a directory: itself, or its nearest ancestor that is one.
  const owner = (rel) => {
    for (let at = rel; at !== ""; at = at.includes("/") ? at.slice(0, at.lastIndexOf("/")) : "") {
      if (dirs.get(at)?.type === "entry") return dirs.get(at);
    }
    return null;
  };
  const entries = new Map();
  for (const d of dirs.values()) {
    if (d.type !== "entry") continue;
    const m = d.manifest ?? null;
    entries.set(d.rel, {
      rel: d.rel,
      name: m?.name ?? null,
      version: typeof m?.version === "string" ? m.version : null,
      licence: m ? licenceOf(m) : null,
      author: m ? personOf(m.author) : null,
      copyright: typeof m?.copyright === "string" ? m.copyright : null,
      files: [],
      includes: [],
      fonts: [],
      standard: [],
      table: null,
      source: null,
    });
  }
  const used = { packages: new Set(), sources: new Set(), files: new Set() };
  for (const d of dirs.values()) {
    const held = owner(d.rel);
    if (d.type === "part") {
      if (!held) errors.push(`${where(d.rel)}: its package.json names no package and no licence, and no package holds it`);
      else entries.get(held.rel).includes.push(d.rel);
    }
    const into = held && entries.get(held.rel);
    const inner = (name) => (held && d.rel !== held.rel ? `${d.rel.slice(held.rel.length + 1)}/${name}` : name);
    if (d.type === "entry" || d.type === "part") {
      for (const name of d.files.filter(isLicenceFile)) {
        if (!into) continue;
        const path = d.rel ? `${d.rel}/${name}` : name;
        try {
          into.files.push({ rel: inner(name), text: licenceText(readFileSync(join(d.abs, name)), where(path)) });
        } catch (e) {
          errors.push(e.message);
        }
      }
    }
    for (const name of d.files.filter((f) => FONT.test(f))) {
      const path = d.rel ? `${d.rel}/${name}` : name;
      const row = table.files?.[path];
      if (!into) {
        errors.push(`${where(path)}: a font no vendored package holds`);
        continue;
      }
      if (!row) {
        errors.push(`${where(path)}: a font the reviewed table does not name`);
        continue;
      }
      used.files.add(path);
      let names;
      try {
        names = fontNames(readFileSync(join(d.abs, name)));
      } catch (e) {
        errors.push(`${where(path)}: ${e.message}`);
        continue;
      }
      const keys = Object.keys(row.nameTable).sort((a, b) => Number(a) - Number(b));
      if (keys.length === 0 || keys.some((k) => (names[k] ?? null) !== row.nameTable[k])) {
        errors.push(`${where(path)}: its name table's licence (${nameFields(keys, (k) => names[k])}) is not the reviewed table's (${nameFields(keys, (k) => row.nameTable[k])})`);
        continue;
      }
      if (!texts.has(row.licence)) {
        errors.push(`${where(path)}: no text held for ${row.licence}`);
        continue;
      }
      into.fonts.push({ rel: inner(name), licence: row.licence, description: names[13] ?? null, url: names[14] ?? null, copyright: names[0] ?? null, upstream: row.upstream });
    }
  }
  for (const e of entries.values()) {
    let ids = e.licence ? licenceIds(e.licence) : [];
    if (e.files.length === 0) {
      const row = table.packages?.[e.rel];
      if (ids.length > 0) {
        const missing = ids.filter((id) => !texts.has(id));
        if (missing.length > 0) errors.push(`${where(e.rel)}: no licence file, and no text held for ${missing.join(", ")}`);
        else e.standard = ids;
      } else if (row && row.name === e.name) {
        used.packages.add(e.rel);
        ids = licenceIds(row.licence);
        const missing = ids.filter((id) => !texts.has(id));
        if (missing.length > 0) errors.push(`${where(e.rel)}: no text held for ${missing.join(", ")}`);
        e.table = row;
        e.standard = ids;
      } else {
        errors.push(`${where(e.rel)}: no licence file, no declared licence, and not in the reviewed table`);
      }
    }
    if (isMpl(ids, e.files.map((f) => f.text))) {
      const src = table.sources?.[e.rel];
      if (!src) {
        errors.push(`${where(e.rel)}: under MPL, and the reviewed table names no source for it`);
      } else {
        used.sources.add(e.rel);
        if ((e.name !== null && src.name !== e.name) || (e.version !== null && src.version !== e.version)) {
          errors.push(`${where(e.rel)}: the reviewed table's source is ${src.name} ${src.version}, not ${e.name} ${e.version ?? "(no version stated)"}`);
        } else {
          e.source = src;
        }
      }
    }
  }
  for (const [rel, row] of Object.entries(table.packages ?? {})) {
    if (!used.packages.has(rel)) errors.push(`the reviewed table names ${where(rel)}, which is not a vendored package without a licence file or a declared licence named ${row.name}`);
  }
  for (const rel of Object.keys(table.sources ?? {})) {
    if (!used.sources.has(rel)) errors.push(`the reviewed table names a source for ${where(rel)}, which is not a vendored package under MPL`);
  }
  for (const rel of Object.keys(table.files ?? {})) {
    if (!used.files.has(rel)) errors.push(`the reviewed table names ${where(rel)}, which is not a font there`);
  }
  return { entries: [...entries.values()].sort((a, b) => byBytes(a.rel, b.rel)), errors };
}

/** A vendored package's entry in the notices (render's `vendored`). */
function vendoredEntry(of, directory, e, needed) {
  const out = ["", RULE, `${of.name} ${of.version}: ${directory}/${e.rel}`];
  if (e.name === null) out.push("Package: none, the directory holding a licence file and no package.json");
  else out.push(e.version === null ? `Package: ${e.name}, its package.json stating no version` : `Package: ${e.name} ${e.version}`);
  if (e.table) {
    out.push(`Licence: ${e.table.licence}, as its upstream states it (the repository's reviewed table)`, `Upstream: ${e.table.upstream}`, `Statement: ${e.table.statement}`, ...e.table.copyright);
  } else {
    out.push(`Licence: ${e.licence ?? "none declared"}`);
  }
  if (e.author) out.push(`Author: ${e.author}`);
  if (e.standard.length > 0 && !e.table) out.push(e.copyright ? `Copyright: ${e.copyright}` : "Its package.json states no copyright.");
  if (e.source) out.push(`Source: ${e.source.name} ${e.source.version}, the package's own published source: ${e.source.source} (${e.source.integrity})`);
  for (const rel of e.includes) out.push(`Includes ${directory}/${rel}, whose package.json names no package and no licence.`);
  for (const f of e.files) out.push("", `--- ${f.rel} ---`, f.text.trimEnd());
  if (e.standard.length > 0) {
    for (const id of e.standard) needed.add(id);
    out.push("", `The directory holds no licence file. The text of ${e.standard.join(", ")} follows at the end of this file.`);
  }
  for (const f of e.fonts) {
    needed.add(f.licence);
    const stated = [f.description && `licence description ${f.description}`, f.url && `licence URL ${f.url}`].filter(Boolean).join("; ");
    out.push(
      "",
      `--- ${f.rel}, a font under a licence of its own ---`,
      `Licence: ${f.licence}, as its name table states it (${stated}) and the reviewed table records it`,
      `Copyright: ${f.copyright ?? "the font states none"}`,
      `Upstream: ${f.upstream}`,
      `The text of ${f.licence} follows at the end of this file.`,
    );
  }
  return out;
}

/**
 * Builds the file. `packages`: { name, version, manifest, dir }; `bundled`: whether they
 * include the application's production dependencies (--pnpm); `vendored`, when given:
 * { of: { name, version }, directory, entries } from vendoredPackages, whose package's own
 * entry then leaves out that directory's files. Returns { text, errors }.
 */
export function render({ image, base, baseSoftware, packages, texts, bundled = false, vendored = null }) {
  const byKey = new Map();
  for (const p of packages) {
    if (p.name.startsWith("@cyberguard/")) continue; // CyberGuard's own: LICENSE
    const key = `${p.name}@${p.version}`;
    if (!byKey.has(key)) byKey.set(key, p);
  }
  const sorted = [...byKey.values()].sort((a, b) =>
    a.name === b.name ? a.version.localeCompare(b.version) : a.name.localeCompare(b.name),
  );
  const errors = [];
  const needed = new Set();
  const rule = "=".repeat(78);
  const parts = [
    `Third-party notices: CyberGuard ${image}`,
    "",
    "This image carries CyberGuard, under the licence in LICENSE beside this file, and the",
    "third-party software named below.",
    "",
    `Base image: ${base}`,
    `The base image's software (${baseSoftware}) is distributed as its publisher distributes`,
    "it, with the licence information it carries.",
    "",
    `The Node packages named below: ${sorted.length}. They are those of the image's node_modules${
      bundled ? " and the application's production dependencies, whose code its compiled bundles may carry" : ""
    }.`,
    "For each, its name and version, its declared licence, its author and repository where its",
    "manifest names them, and the text of each licence or notice file the package holds.",
  ];
  for (const p of sorted) {
    const licence = licenceOf(p.manifest);
    const author = personOf(p.manifest.author);
    const repository = repositoryOf(p.manifest);
    parts.push("", rule, `${p.name} ${p.version}`, `Licence: ${licence ?? "(none declared)"}`);
    if (author) parts.push(`Author: ${author}`);
    if (repository) parts.push(`Repository: ${repository}`);
    if (!existsSync(join(p.dir, "package.json"))) {
      errors.push(`${p.name}@${p.version}: its files are not at ${p.dir}`);
      continue;
    }
    let files = licenceFiles(p.dir).map((file) => ({ file, rel: relative(p.dir, file).replaceAll("\\", "/") }));
    if (vendored && p.name === vendored.of.name && p.version === vendored.of.version) {
      files = files.filter((f) => !f.rel.startsWith(`${vendored.directory}/`));
      parts.push(`Its packages vendored under ${vendored.directory} are named below, each with its own files.`);
    }
    const read = [];
    for (const { file, rel } of files) {
      try {
        read.push({ rel, text: licenceText(readFileSync(file), rel) });
      } catch (e) {
        errors.push(`${p.name}@${p.version}: ${e.message}`);
      }
    }
    const ids = licence ? licenceIds(licence) : [];
    // SPEC-029 §3, MPL's scope: the package's own published source.
    if (isMpl(ids, read.map((f) => f.text))) {
      parts.push(`Source: ${p.name} ${p.version}, the package's own published source, as the npm registry publishes it: ${npmTarball(p.name, p.version)}`);
    }
    if (files.length > 0) {
      for (const f of read) parts.push("", `--- ${f.rel} ---`, f.text.trimEnd());
      continue;
    }
    const missing = ids.filter((id) => !texts.has(id));
    if (ids.length === 0 || missing.length > 0) {
      errors.push(
        `${p.name}@${p.version}: no licence file, and ${
          ids.length === 0 ? "no declared licence" : `no text held for ${missing.join(", ")}`
        }`,
      );
      continue;
    }
    for (const id of ids) needed.add(id);
    parts.push(
      "",
      `The package holds no licence file. The text of ${ids.join(", ")} follows at the end of`,
      "this file.",
    );
  }
  if (vendored) {
    const { of, directory, entries } = vendored;
    parts.push(
      "",
      rule,
      `The packages ${of.name} ${of.version} vendors under its ${directory}: ${entries.length}.`,
      "Each is named by its directory there, with its name and version where its package.json gives",
      "them, its declared licence, and the text of each licence or notice file the directory holds;",
      "one that holds none is given the standard text of its licence, which follows at the end of",
      "this file, as is a file it ships under a licence of its own, such as a font.",
    );
    for (const e of entries) parts.push(...vendoredEntry(of, directory, e, needed));
  }
  if (needed.size > 0) {
    parts.push("", rule, "The texts of the licences named above for the packages and files that hold no licence file");
    for (const id of [...needed].sort()) {
      parts.push("", rule, id, "", texts.get(id).trimEnd());
    }
  }
  parts.push("");
  return { text: parts.join("\n"), errors };
}

function arg(name) {
  const i = process.argv.indexOf(name);
  if (i === -1) return undefined;
  const v = process.argv[i + 1];
  if (v === undefined || v.startsWith("--")) throw new Error(`${name} needs a value`);
  return v;
}

function readTexts() {
  const texts = new Map();
  for (const f of safeList(TEXTS)) {
    if (f.endsWith(".txt")) texts.set(basename(f, ".txt"), readFileSync(join(TEXTS, f), "utf8"));
  }
  return texts;
}

// Run as a command, by whatever path: the loader resolves links in its own URL.
if (process.argv[1] && fileURLToPath(import.meta.url) === realpathSync(resolve(process.argv[1]))) {
  try {
    const image = arg("--image");
    const base = arg("--base");
    const baseSoftware = arg("--base-software");
    const out = arg("--out");
    if (!image || !base || !baseSoftware || !out) {
      throw new Error("--image, --base, --base-software and --out are required");
    }
    const packages = [];
    const modules = arg("--modules");
    if (modules) {
      const sources = arg("--sources");
      for (const { path, manifest } of packageDirs(modules)) {
        const dir = sources ? join(sources, relative(modules, path)) : path;
        packages.push({ name: manifest.name, version: manifest.version ?? "", manifest, dir });
      }
    }
    const pnpm = arg("--pnpm");
    if (pnpm) {
      for (const list of Object.values(JSON.parse(readFileSync(pnpm, "utf8")))) {
        for (const p of list) {
          for (const dir of p.paths ?? []) {
            const manifest = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
            if (typeof manifest.name !== "string") continue;
            packages.push({ name: manifest.name, version: manifest.version ?? "", manifest, dir });
          }
        }
      }
    }
    const texts = readTexts();
    const failures = [];
    let vendored = null;
    const tablePath = arg("--vendored");
    if (tablePath) {
      // The table's package, as the image ships it, its files read where its packages' are.
      const table = JSON.parse(readFileSync(tablePath, "utf8"));
      const shipped = packages.filter((p) => p.name === table.package);
      if (new Set(shipped.map((p) => p.version)).size !== 1) {
        throw new Error(`the reviewed table names ${table.package}, which the image does not ship at one version`);
      }
      const of = { name: table.package, version: shipped[0].version };
      const found = vendoredPackages(join(shipped[0].dir, ...table.directory.split("/")), table, texts, of);
      failures.push(...found.errors);
      vendored = { of, directory: table.directory, entries: found.entries };
    }
    const { text, errors } = render({
      image,
      base,
      baseSoftware,
      packages,
      texts,
      bundled: Boolean(pnpm),
      vendored,
    });
    errors.unshift(...failures);
    for (const e of errors) process.stderr.write(`third-party notices: ${e}\n`);
    if (errors.length > 0) process.exit(1);
    writeFileSync(out, text);
    process.stdout.write(`third-party notices: ${out}\n`);
  } catch (e) {
    process.stderr.write(`third-party notices: ${e instanceof Error ? e.message : String(e)}\n`);
    process.exit(1);
  }
}
