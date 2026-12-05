#!/usr/bin/env node
// SPEC-029 §Data contracts §3 and §4 (debt #130): the operating-system packages an image holds,
// as its package database records them (Alpine's /lib/apk/db/installed): each with its name,
// version, origin and licence, and, for each under GPL, LGPL or MPL, alone or among other
// licences, the name of the release's asset that holds its origin's source. Each image's build
// appends this section to its THIRD-PARTY-NOTICES, read from the pruned root its final stage
// copies, so that it names what the image holds.
//
//   node os-packages.mjs --installed <installed database> --version <release version>
//
// It writes the section to standard output, and fails on a package the database records
// without a name, a version, an origin or a licence.
import { readFileSync, realpathSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const NL = String.fromCharCode(10);
const RULE = "=".repeat(78);

/** The release's asset that holds the source of the images' packages under GPL, LGPL or MPL (§4). */
export const imageSourcesAsset = (version) => `cyberguard-image-sources-${version}.tar`;

/** Whether a licence, alone or among others, asks for the source: GPL, LGPL (or AGPL) or MPL. */
export const asksForSource = (licence) => /\b(A|L)?GPL|\bMPL/i.test(licence);

/** The packages of an apk installed database: { name, version, origin, licence }, by name. */
export function parseInstalled(text) {
  const packages = [];
  for (const block of text.replace(/\r\n?/g, NL).split(/\n\s*\n/)) {
    const fields = {};
    for (const line of block.split(NL)) {
      const m = /^([A-Za-z]):(.*)$/.exec(line);
      if (m && !(m[1] in fields)) fields[m[1]] = m[2];
    }
    if (Object.keys(fields).length === 0) continue;
    const p = { name: fields.P, version: fields.V, origin: fields.o, licence: fields.L };
    const missing = Object.entries(p).filter(([, v]) => !v).map(([k]) => k);
    if (missing.length > 0) throw new Error(`a package of the database has no ${missing.join(", ")}: ${p.name ?? block.split(NL)[0]}`);
    packages.push(p);
  }
  return packages.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
}

/** The notices' section: each package, and the asset for each that asks for its source. */
export function renderOsPackages(packages, asset) {
  const out = [
    "",
    RULE,
    `The operating-system packages the image holds: ${packages.length}, as its package database,`,
    "/lib/apk/db/installed, records them: each with its version, its origin (the Alpine package",
    "its source is filed under) and its licence. Each under GPL, LGPL or MPL, alone or among other",
    "licences, names the release's asset that holds its origin's source.",
    "",
    ...packages.map(
      (p) => `${p.name} ${p.version}, origin ${p.origin}, licence ${p.licence}${asksForSource(p.licence) ? `; its source: ${asset}` : ""}`,
    ),
  ];
  return `${out.join(NL)}${NL}`;
}

function arg(name) {
  const i = process.argv.indexOf(name);
  if (i === -1) return undefined;
  const v = process.argv[i + 1];
  if (v === undefined || v.startsWith("--")) throw new Error(`${name} needs a value`);
  return v;
}

// Run as a command, by whatever path: the loader resolves links in its own URL.
if (process.argv[1] && fileURLToPath(import.meta.url) === realpathSync(resolve(process.argv[1]))) {
  try {
    const installed = arg("--installed");
    const version = arg("--version");
    if (!installed || !version) throw new Error("--installed and --version are required");
    process.stdout.write(renderOsPackages(parseInstalled(readFileSync(installed, "utf8")), imageSourcesAsset(version)));
  } catch (e) {
    process.stderr.write(`os packages: ${e instanceof Error ? e.message : String(e)}\n`);
    process.exit(1);
  }
}
