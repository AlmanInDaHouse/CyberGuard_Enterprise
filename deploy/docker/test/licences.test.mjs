// SPEC-023 deploy_ac_019's licence half (§Operational §12, debt #112): the licence checker
// fails, naming the package, on a fixture with a licence outside the allowlist, and reads the
// SPDX expressions as the allowlist says. That it passes on the repository is deploy-ci.yml's
// step and dependency-audit.yml's licences job, which run it over the installed dependencies.
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { admitted, cargoPackages, LINUX_ROOTS, pnpmPackages, refused } from "../../../.github/scripts/check-licences.mjs";
import { REPO, run } from "./lib.mjs";

const ALLOWED = new Set(["MIT", "Apache-2.0", "BSD-3-Clause"]);

test("an SPDX expression: OR admits one side, AND both, WITH its base, X/Y as OR; Unknown and a malformed one are not admitted", () => {
  assert.equal(admitted("MIT", ALLOWED), true);
  assert.equal(admitted("GPL-3.0-only", ALLOWED), false);
  assert.equal(admitted("MIT OR GPL-3.0-only", ALLOWED), true);
  assert.equal(admitted("MIT AND GPL-3.0-only", ALLOWED), false);
  assert.equal(admitted("(MIT OR Apache-2.0) AND BSD-3-Clause", ALLOWED), true);
  assert.equal(admitted("(MIT OR GPL-2.0-only) AND LGPL-3.0-or-later", ALLOWED), false);
  assert.equal(admitted("Apache-2.0 WITH LLVM-exception OR GPL-2.0-only", ALLOWED), true);
  assert.equal(admitted("MIT/Apache-2.0", ALLOWED), true);
  assert.equal(admitted("Unknown", ALLOWED), false);
  assert.throws(() => admitted("(MIT OR Apache-2.0", ALLOWED));
  assert.throws(() => admitted("MIT WITH )", ALLOWED));
});

// The setup's cg-setup is read with the agent (SPEC-024 Amendment 2026-11-14, point 4): a
// crate of cg-setup alone is read too, and the workspace's own packages are not.
test("the agent's and the setup's crates are their normal dependencies, transitively, without their development ones", () => {
  const pkg = (name) => ({ id: `${name} 1.0.0`, name, version: "1.0.0", license: "MIT" });
  const normal = [{ kind: null, target: null }];
  const json = {
    packages: [pkg("cg-agent"), pkg("cg-setup"), pkg("serde"), pkg("serde_derive"), pkg("bollard"), pkg("pem")],
    resolve: {
      nodes: [
        { id: "cg-agent 1.0.0", deps: [{ pkg: "serde 1.0.0", dep_kinds: normal }, { pkg: "bollard 1.0.0", dep_kinds: [{ kind: "dev", target: null }] }] },
        { id: "cg-setup 1.0.0", deps: [{ pkg: "cg-agent 1.0.0", dep_kinds: normal }, { pkg: "pem 1.0.0", dep_kinds: normal }] },
        { id: "serde 1.0.0", deps: [{ pkg: "serde_derive 1.0.0", dep_kinds: normal }] },
        { id: "serde_derive 1.0.0", deps: [] },
        { id: "bollard 1.0.0", deps: [] },
        { id: "pem 1.0.0", deps: [] },
      ],
    },
  };
  assert.deepEqual(cargoPackages(json).map((p) => p.name).sort(), ["pem", "serde", "serde_derive"]);
  // On Linux there is no setup (SPEC-043 §Operational §10, point 6).
  assert.deepEqual(cargoPackages(json, LINUX_ROOTS).map((p) => p.name).sort(), ["serde", "serde_derive"]);
});

test("a package the allowlist names is admitted under its licence too, and under no other outside the list", () => {
  const allowlist = { licences: ["MIT"], packages: [{ ecosystem: "npm", name: "caniuse-lite", licence: "CC-BY-4.0", reason: "data" }] };
  const pkg = (licence) => ({ ecosystem: "npm", name: "caniuse-lite", version: "1.0.0", licence });
  assert.deepEqual(refused([pkg("CC-BY-4.0"), pkg("MIT")], allowlist), []);
  const changed = refused([pkg("GPL-3.0-only")], allowlist);
  assert.equal(changed.length, 1);
  assert.equal(changed[0].name, "caniuse-lite");
});

test("no install carries sharp: the root manifest leaves it out, and the lockfile resolves no sharp or @img package (SPEC-023 Amendment 2026-10-26, item 3)", () => {
  const manifest = JSON.parse(readFileSync(join(REPO, "package.json"), "utf8"));
  assert.ok(manifest.pnpm?.ignoredOptionalDependencies?.includes("sharp"));
  const lock = readFileSync(join(REPO, "pnpm-lock.yaml"), "utf8");
  // A resolved package is keyed name@version, quoted or not, in packages: and snapshots:.
  const resolved = lock.split("\n").filter((l) => /^\s+'?(sharp|@img\/[^@'\s]+)@/.test(l));
  assert.deepEqual(resolved, []);
  // The same pattern finds a package the lockfile does resolve.
  assert.ok(lock.split("\n").some((l) => /^\s+'?next@/.test(l)));
});

test("the repository's allowlist admits no LGPL, sharp's libvips builds included (SPEC-023 Amendment 2026-10-26, item 3)", () => {
  const allowlist = JSON.parse(readFileSync(join(REPO, ".github", "scripts", "licences-allowed.json"), "utf8"));
  const pkg = (name, licence) => ({ ecosystem: "npm", name, version: "1.2.0", licence });
  const lgpl = [
    pkg("@img/sharp-libvips-linux-x64", "LGPL-3.0-or-later"),
    pkg("@img/sharp-libvips-linuxmusl-x64", "LGPL-3.0-or-later"),
    pkg("@img/sharp-win32-x64", "Apache-2.0 AND LGPL-3.0-or-later"),
    pkg("some-lgpl-thing", "LGPL-2.1-only"),
  ];
  assert.deepEqual(
    refused(lgpl, allowlist).map((p) => p.name),
    lgpl.map((p) => p.name),
  );
});

test("the checker fails on a fixture with a licence outside the list, naming the package, and writes its report", () => {
  const dir = mkdtempSync(join(tmpdir(), "cg-licences-"));
  try {
    const pnpm = {
      MIT: [{ name: "left-pad", versions: ["1.3.0"], license: "MIT" }],
      "GPL-3.0-only": [{ name: "copyleft-thing", versions: ["2.0.0"], license: "GPL-3.0-only" }],
    };
    const cargo = {
      packages: [
        { id: "cg-agent 0.1.0", name: "cg-agent", version: "0.1.0", license: "Apache-2.0" },
        { id: "cg-setup 0.1.0", name: "cg-setup", version: "0.1.0", license: "Apache-2.0" },
        { id: "agpl-crate 0.3.0", name: "agpl-crate", version: "0.3.0", license: "AGPL-3.0-only" },
      ],
      resolve: {
        nodes: [
          { id: "cg-agent 0.1.0", deps: [{ pkg: "agpl-crate 0.3.0", dep_kinds: [{ kind: null, target: null }] }] },
          { id: "cg-setup 0.1.0", deps: [{ pkg: "cg-agent 0.1.0", dep_kinds: [{ kind: null, target: null }] }] },
          { id: "agpl-crate 0.3.0", deps: [] },
        ],
      },
    };
    // What the agent takes for Linux: the same crate, and one that Windows has not.
    const linux = {
      packages: [
        { id: "cg-agent 0.1.0", name: "cg-agent", version: "0.1.0", license: "Apache-2.0" },
        { id: "agpl-crate 0.3.0", name: "agpl-crate", version: "0.3.0", license: "AGPL-3.0-only" },
        { id: "inotify-thing 0.2.0", name: "inotify-thing", version: "0.2.0", license: "LGPL-2.1-only" },
      ],
      resolve: {
        nodes: [
          {
            id: "cg-agent 0.1.0",
            deps: ["agpl-crate 0.3.0", "inotify-thing 0.2.0"].map((pkg) => ({ pkg, dep_kinds: [{ kind: null, target: "cfg(unix)" }] })),
          },
          { id: "agpl-crate 0.3.0", deps: [] },
          { id: "inotify-thing 0.2.0", deps: [] },
        ],
      },
    };
    writeFileSync(join(dir, "pnpm.json"), JSON.stringify(pnpm));
    writeFileSync(join(dir, "cargo.json"), JSON.stringify(cargo));
    writeFileSync(join(dir, "linux.json"), JSON.stringify(linux));
    const both = ["--cargo", join(dir, "cargo.json"), "--cargo-linux", join(dir, "linux.json")];
    const r = run(process.execPath, [join(REPO, ".github", "scripts", "check-licences.mjs"), "--pnpm", join(dir, "pnpm.json"), ...both, "--report", join(dir, "report.md")]);
    assert.equal(r.status, 1, r.stdout + r.stderr);
    assert.match(r.stderr, /licence not admitted: npm copyleft-thing@2\.0\.0: GPL-3\.0-only/);
    assert.match(r.stderr, /licence not admitted: crate agpl-crate@0\.3\.0: AGPL-3\.0-only/);
    assert.match(r.stderr, /licence not admitted: crate inotify-thing@0\.2\.0: LGPL-2\.1-only/);
    assert.equal(r.stderr.split("agpl-crate@0.3.0").length, 2, "a crate of both systems, once");
    assert.doesNotMatch(r.stderr, /left-pad/);
    // An input that yields no package of an ecosystem fails rather than passes.
    writeFileSync(join(dir, "none.json"), "{}");
    const none = run(process.execPath, [join(REPO, ".github", "scripts", "check-licences.mjs"), "--pnpm", join(dir, "none.json"), ...both]);
    assert.equal(none.status, 1);
    assert.match(none.stderr, /no npm packages read/);
    writeFileSync(join(dir, "linux.json"), JSON.stringify({ ...linux, resolve: { nodes: [] } }));
    const noLinux = run(process.execPath, [join(REPO, ".github", "scripts", "check-licences.mjs"), "--pnpm", join(dir, "pnpm.json"), ...both]);
    assert.equal(noLinux.status, 1);
    assert.match(noLinux.stderr, /no crates for Linux read/);
    const report = readFileSync(join(dir, "report.md"), "utf8");
    assert.ok(report.includes("| npm | left-pad | 1.3.0 | MIT |"), report);
    assert.ok(report.includes("| crate | agpl-crate | 0.3.0 | AGPL-3.0-only |"), report);
    assert.ok(report.includes("| crate | inotify-thing | 0.2.0 | LGPL-2.1-only |"), report);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
