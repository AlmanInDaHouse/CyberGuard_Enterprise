// SPEC-023 §Operational §12, its Amendment 2026-10-26, item 4: the release's bundle step and
// image builds. Its first part tests the bundle step's rewrites on the repository's files.
// Its second reads the release dry run that deploy-ci.yml writes before this file runs
// (CG_TEST_RELEASE_DIR, with CG_TEST_RELEASE_VERSION): deploy_ac_019's dry-run half (each
// image built with BuildKit's SBOM and provenance attached; the bundle), deploy_ac_001's
// clause over the published bundle's compose (every image pinned by digest), and SPEC-029
// notices_ac_007's last clause (the image-sources asset against the five images' databases).
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, test } from "node:test";
import { LEFT_OUT, rewriteCompose, rewriteReadme } from "../../../.github/scripts/release-bundle.mjs";
import { IMAGES, REGISTRY } from "../../../.github/scripts/release-images.mjs";
import { BUNDLE, ok, REPO, run, SECRETS, tarEntries } from "./lib.mjs";

const DIR = process.env.CG_TEST_RELEASE_DIR;
const VERSION = process.env.CG_TEST_RELEASE_VERSION;
const fakeDigest = (name) => `sha256:${createHash("sha256").update(name).digest("hex")}`;
const FAKE = Object.fromEntries(IMAGES.map(({ name }) => [name, fakeDigest(name)]));

describe("the bundle step's rewrites", () => {
  const compose = readFileSync(join(BUNDLE, "docker-compose.yml"), "utf8");

  test("names each product image by version and digest, and leaves the stores' as they are", () => {
    const out = rewriteCompose(compose, "1.2.3", FAKE);
    const images = [...out.matchAll(/^\s*image:\s*(\S+)\s*$/gm)].map((m) => m[1]);
    const before = [...compose.matchAll(/^\s*image:\s*(\S+)\s*$/gm)].map((m) => m[1]);
    assert.equal(images.length, before.length);
    for (const [i, image] of images.entries()) {
      const product = /\/cyberguard-([a-z]+):/.exec(before[i]);
      if (product) {
        assert.equal(image, `${REGISTRY}/cyberguard-${product[1]}:1.2.3@${FAKE[product[1]]}`);
      } else {
        assert.equal(image, before[i]);
      }
    }
    // The nine product services, the three one-shots among them, and each of the five images.
    assert.equal(images.filter((i) => i.startsWith(`${REGISTRY}/`)).length, 9);
    for (const { name } of IMAGES) assert.ok(images.some((i) => i.includes(`/cyberguard-${name}:1.2.3@`)));
  });

  test("refuses a missing digest, and a compose that names an image nowhere", () => {
    const { proxy: _, ...noProxy } = FAKE;
    assert.throws(() => rewriteCompose(compose, "1.2.3", noProxy), /no digest for proxy/);
    const withoutApi = compose.replace(/^.*cyberguard-api:.*$/gm, "");
    assert.throws(() => rewriteCompose(withoutApi, "1.2.3", FAKE), /names no api image/);
  });

  test("refuses an image left without a digest", () => {
    const extra = `${compose}\n  extra:\n    image: example/unpinned:1\n`;
    assert.throws(() => rewriteCompose(extra, "1.2.3", FAKE), /not pinned by digest: example\/unpinned:1/);
  });

  test("release.yml's and deploy-ci.yml's third-party actions are pinned by commit SHA (§Operational §12)", () => {
    for (const workflow of ["release.yml", "deploy-ci.yml"]) {
      const text = readFileSync(join(REPO, ".github", "workflows", workflow), "utf8");
      const uses = [...text.matchAll(/^\s*(?:-\s*)?uses:\s*(\S+)/gm)].map((m) => m[1]);
      assert.ok(uses.length > 0, `${workflow} uses no action`);
      for (const action of uses) assert.match(action, /^[\w.-]+\/[\w.-]+(\/[\w./-]+)?@[0-9a-f]{40}$/, `${workflow}: ${action}`);
    }
  });

  test("deploy-ci.yml's token reads the contents, and the images job's the attestations besides (debt #186)", () => {
    // Each permissions block of the workflow, by its owner: the workflow itself, or the job
    // it is written under. deploy_ac_021's real attestation verifier runs in the images job
    // (SPEC-023 Amendment 2026-10-26, point 7); the dry run inherits the workflow's alone
    // (§Operational §12, its Amendment 2026-10-26, item 4).
    const text = readFileSync(join(REPO, ".github", "workflows", "deploy-ci.yml"), "utf8");
    const blocks = {};
    let inJobs = false;
    let job = null;
    let open = null;
    for (const line of text.split("\n")) {
      if (/^\s*(#.*)?$/.test(line)) continue;
      const indent = line.length - line.trimStart().length;
      if (open && indent > open.indent) {
        const entry = /^\s+([a-z-]+):\s*(read|write|none)\s*$/.exec(line);
        assert.ok(entry, `a permission line: ${line}`);
        blocks[open.owner].push(`${entry[1]}: ${entry[2]}`);
        continue;
      }
      open = null;
      if (/^jobs:\s*$/.test(line)) inJobs = true;
      const name = inJobs ? /^ {2}([A-Za-z_][\w-]*):\s*$/.exec(line) : null;
      if (name) job = name[1];
      const permissions = /^(\s*)permissions:\s*$/.exec(line);
      if (permissions) {
        const owner = permissions[1].length === 0 ? "workflow" : job;
        assert.ok(owner && !(owner in blocks), `one permissions block for ${owner}`);
        blocks[owner] = [];
        open = { owner, indent: permissions[1].length };
      }
      assert.doesNotMatch(line, /^\s*permissions:\s*\S/, "a permissions block, not an inline value");
    }
    assert.deepEqual(blocks, {
      workflow: ["contents: read"],
      images: ["contents: read", "attestations: read"],
    });
  });

  test("points the README at the release's tag", () => {
    const out = rewriteReadme(readFileSync(join(BUNDLE, "README.md"), "utf8"), "1.2.3");
    assert.ok(out.includes("/blob/v1.2.3/docs/operations/install.md"));
    assert.ok(!out.includes("<version>"));
  });
});

/** An OCI layout's blob, by digest. */
function blob(layout, digest) {
  return readFileSync(join(layout, "blobs", ...digest.split(":")));
}
const json = (layout, digest) => JSON.parse(blob(layout, digest).toString("utf8"));

describe("the release dry run", { skip: !DIR && "no release dry run (CG_TEST_RELEASE_DIR)" }, () => {
  const digests = DIR ? JSON.parse(readFileSync(join(DIR, "digests.json"), "utf8")) : {};
  const bundle = DIR ? join(DIR, `cyberguard-deploy-${VERSION}.tar.gz`) : "";

  for (const { name } of IMAGES) {
    test(`deploy_ac_019: the ${name} image carries an SBOM and a provenance attestation`, () => {
      const layout = join(DIR, name);
      const top = JSON.parse(readFileSync(join(layout, "index.json"), "utf8"));
      assert.equal(top.manifests[0].digest, digests[name]);
      const index = json(layout, digests[name]);
      const image = index.manifests.find((m) => m.platform?.os === "linux" && m.platform?.architecture === "amd64");
      assert.ok(image, "no linux/amd64 image in the index");
      const attestation = index.manifests.find(
        (m) =>
          m.annotations?.["vnd.docker.reference.type"] === "attestation-manifest" &&
          m.annotations?.["vnd.docker.reference.digest"] === image.digest,
      );
      assert.ok(attestation, "no attestation manifest for the image");
      const layers = json(layout, attestation.digest).layers;
      const types = layers.map((l) => l.annotations?.["in-toto.io/predicate-type"]);
      assert.ok(types.includes("https://spdx.dev/Document"), `predicates: ${types}`);
      assert.ok(types.some((t) => /^https:\/\/slsa\.dev\/provenance\//.test(t ?? "")), `predicates: ${types}`);
      // The labels the release sets from its version and its commit.
      const config = json(layout, json(layout, image.digest).config.digest);
      // The labels of §Data contracts §2 and no other of their prefix, as the release builds
      // them (Amendment 2026-10-26, item 1): the release adds none of its own.
      const oci = Object.keys(config.config.Labels).filter((k) => k.startsWith("org.opencontainers.image."));
      assert.deepEqual(
        oci.sort(),
        ["description", "documentation", "licenses", "revision", "source", "title", "url", "vendor", "version"].map(
          (k) => `org.opencontainers.image.${k}`,
        ),
      );
      assert.equal(config.config.Labels["org.opencontainers.image.version"], VERSION);
      if (process.env.CG_TEST_REVISION) {
        assert.equal(config.config.Labels["org.opencontainers.image.revision"], process.env.CG_TEST_REVISION);
      }
      // The SBOM lists the operating-system packages and, in a Node image, the Node packages
      // installed in it (Amendment 2026-10-26, item 4), each by its package URL's type.
      const sbom = layers.find((l) => l.annotations?.["in-toto.io/predicate-type"] === "https://spdx.dev/Document");
      const packages = JSON.parse(blob(layout, sbom.digest).toString("utf8")).predicate.packages;
      const named = (type, pkg) =>
        packages.some(
          (p) =>
            p.name === pkg &&
            (p.externalRefs ?? []).some((r) => r.referenceType === "purl" && r.referenceLocator.startsWith(`pkg:${type}/`)),
        );
      assert.ok(named("apk", "musl"), "the SBOM names no Alpine package");
      const node = { ingest: "fastify", api: "fastify", ai: "fastify", dashboard: "next" }[name];
      if (node) assert.ok(named("npm", node), `the SBOM names no ${node}`);
      if (name === "dashboard") {
        assert.ok(!packages.some((p) => p.name === "sharp" || p.name.startsWith("@img/")), "the SBOM names sharp");
      }
    });
  }

  test("notices_ac_007: the image-sources asset holds the source of each package under GPL, LGPL or MPL of the five images' databases, each file SOURCES names with its SHA-512", () => {
    // SPEC-029 §Data contracts §4. Each image's package database and Alpine release, read from
    // its layout's linux/amd64 image, the last layer holding a file winning.
    const top = `cyberguard-image-sources-${VERSION}`;
    const files = new Map(
      tarEntries(readFileSync(join(DIR, `${top}.tar`)))
        .filter((e) => e.type === "0")
        .map((e) => [e.name, e.data]),
    );
    const sources = files.get(`${top}/SOURCES`)?.toString("utf8");
    assert.ok(sources, "no SOURCES in the asset");
    let needed = 0;
    for (const { name } of IMAGES) {
      const layout = join(DIR, name);
      const index = json(layout, digests[name]);
      const image = index.manifests.find((m) => m.platform?.os === "linux" && m.platform?.architecture === "amd64");
      const held = new Map();
      for (const layer of json(layout, image.digest).layers) {
        for (const e of tarEntries(blob(layout, layer.digest))) {
          if (e.name === "lib/apk/db/installed" || e.name === "etc/alpine-release") held.set(e.name, e.data.toString("utf8"));
        }
      }
      const minor = /^(\d+\.\d+)\./.exec(held.get("etc/alpine-release") ?? "")?.[1];
      assert.ok(minor && held.has("lib/apk/db/installed"), `${name}: no package database or Alpine release`);
      const branch = `${minor}-stable`;
      for (const block of held.get("lib/apk/db/installed").split(/\n\s*\n/)) {
        const field = (k) => new RegExp(`^${k}:(.*)$`, "m").exec(block)?.[1];
        const [pkg, version, origin, licence] = ["P", "V", "o", "L"].map(field);
        if (!pkg || !/\b(A|L)?GPL|\bMPL/i.test(licence)) continue;
        needed += 1;
        const dir = `${top}/${branch}/${origin}-${version}/aports/`;
        const apkbuild = [...files.keys()].find((k) => k.startsWith(dir) && k.endsWith("/APKBUILD"));
        assert.ok(apkbuild, `${name}: no source for ${pkg} ${version} (origin ${origin})`);
        const text = files.get(apkbuild).toString("utf8");
        assert.equal(`${/^pkgver=(.*)$/m.exec(text)?.[1]}-r${/^pkgrel=(.*)$/m.exec(text)?.[1]}`, version, `${apkbuild} gives another version`);
        assert.ok(sources.split("\n").includes(`${branch} ${origin} ${version}`), `SOURCES names no ${branch} ${origin} ${version}`);
        // Read apart from SOURCES: each file the APKBUILD's sha512sums names is in the asset,
        // under the origin's distfiles or its aports directory, with that SHA-512.
        const sumsText = /^sha512sums="([^"]*)"/m.exec(text)?.[1] ?? "";
        const sums = [...sumsText.matchAll(/^([0-9a-f]{128})\s+(\S+)$/gm)];
        assert.ok(sums.length > 0, `${apkbuild} names no sha512sums`);
        const originDir = `${top}/${branch}/${origin}-${version}`;
        const aportsDir = apkbuild.slice(0, -"/APKBUILD".length);
        for (const [, sum, file] of sums) {
          const bytes = files.get(`${originDir}/distfiles/${file}`) ?? files.get(`${aportsDir}/${file}`);
          assert.ok(bytes, `${originDir}: ${file} is not in the asset`);
          assert.equal(createHash("sha512").update(bytes).digest("hex"), sum, `${originDir}: ${file}`);
        }
      }
    }
    assert.ok(needed > 0, "no package under GPL, LGPL or MPL in the five images");
    // Each file SOURCES names, with its SHA-512, under its origin's directory.
    let origin = null;
    let checked = 0;
    for (const line of sources.split("\n")) {
      const head = /^(\S+-stable) (\S+) (\S+)$/.exec(line);
      if (head) origin = `${top}/${head[1]}/${head[2]}-${head[3]}`;
      const sum = /^ {2}sha512 ([0-9a-f]{128}) (\S+)/.exec(line);
      if (!sum) continue;
      const bytes = files.get(`${origin}/${sum[2]}`);
      assert.ok(bytes, `${origin}/${sum[2]} is not in the asset`);
      assert.equal(createHash("sha512").update(bytes).digest("hex"), sum[1], `${origin}/${sum[2]}`);
      checked += 1;
    }
    assert.ok(checked > 0, "SOURCES names no file");
  });

  test("deploy_ac_019: the bundle holds the tracked files of deploy/docker/, with their modes, in one directory", () => {
    const top = `cyberguard-deploy-${VERSION}/`;
    const listing = ok("tar", ["-tzvf", bundle]).split("\n");
    const files = new Map();
    for (const line of listing) {
      const fields = line.trim().split(/\s+/);
      const path = fields.at(-1);
      assert.ok(path.startsWith(top), `outside ${top}: ${path}`);
      if (!fields[0].startsWith("d")) files.set(path.slice(top.length), fields[0]);
    }
    // The tracked files, with the modes the repository gives them, but test/, proxy/ and the
    // tests' override (§Operational §12 as the Amendment 2026-10-26, item 4, states it).
    const outside = (f) => f.startsWith("test/") || f.startsWith("proxy/") || f === "docker-compose.test.yml";
    const tracked = new Map(
      ok("git", ["ls-files", "-s", "deploy/docker"], { cwd: REPO })
        .split("\n")
        .map((l) => /^(\d{6}) \S+ \d+\t(.+)$/.exec(l))
        .map(([, mode, path]) => [path.slice("deploy/docker/".length), mode === "100755" ? "-rwxr-xr-x" : "-rw-r--r--"])
        .filter(([path]) => !outside(path)),
    );
    assert.deepEqual([...files.keys()].sort(), [...tracked.keys()].sort());
    for (const [path, mode] of tracked) assert.equal(files.get(path), mode, path);
    for (const script of ["setup.sh", "backup.sh", "restore.sh"]) assert.equal(tracked.get(script), "-rwxr-xr-x", script);
    // The script under test leaves out the same three.
    assert.deepEqual([...LEFT_OUT].sort(), ["docker-compose.test.yml", "proxy", "test"]);
  });

  test("deploy_ac_001: the published compose pins every image by digest, the product images by the dry run's", () => {
    const work = mkdtempSync(join(tmpdir(), "cg-release-"));
    ok("tar", ["-xzf", bundle, "-C", work]);
    const dir = join(work, `cyberguard-deploy-${VERSION}`);
    const env = [
      "CG_DASHBOARD_HOSTNAME=cg.example.test",
      "CG_AGENT_SERVER_NAMES=cg.example.test",
      ...SECRETS.map((s) => `${s}=${"a".repeat(64)}`),
    ];
    writeFileSync(join(dir, ".env"), `${env.join("\n")}\n`);
    // Without the variables a shell may set that Compose would read before .env: an empty
    // COMPOSE_FILE is not an unset one, but a path, the directory itself.
    const shell = { ...process.env };
    for (const name of Object.keys(shell)) {
      if (name.startsWith("COMPOSE_") || name.startsWith("CG_")) delete shell[name];
    }
    const r = run("docker", ["compose", "config", "--format", "json"], { cwd: dir, env: shell });
    assert.equal(r.status, 0, r.stderr);
    const services = JSON.parse(r.stdout).services;
    for (const [service, { image }] of Object.entries(services)) {
      assert.match(image, /@sha256:[0-9a-f]{64}$/, `${service}: ${image}`);
      const product = /\/cyberguard-([a-z]+):/.exec(image);
      if (product) assert.equal(image, `${REGISTRY}/cyberguard-${product[1]}:${VERSION}@${digests[product[1]]}`);
    }
    assert.ok(
      readFileSync(join(dir, "README.md"), "utf8").includes(`/blob/v${VERSION}/docs/operations/install.md`),
      "the README does not point at the release's tag",
    );
  });
});
