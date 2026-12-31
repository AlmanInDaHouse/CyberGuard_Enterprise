// SPEC-023 §Data contracts §2 and deploy_ac_019's image half, with deploy_ac_001's clause
// on the Dockerfiles: the five product images, built from the commit (deploy-ci.yml builds
// them as cyberguard-<name>:test before this file runs; CG_TEST_IMAGE_TAG names another tag).
// Each runs as its non-root uid, carries LICENSE, NOTICE, the labels of §Data contracts §2
// and a health check, and its Dockerfile pins every base image by digest; in the ingest image
// uid 1000 cannot write the rules or the playbooks; the proxy's Caddy binary carries no file
// capability. The dashboard and the proxy are also started as the bundle runs them
// (read-only, every capability dropped, no new privileges) until their health check passes.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, readdirSync, readFileSync, realpathSync } from "node:fs";
import { request } from "node:http";
import { request as httpsRequest } from "node:https";
import { dirname, join } from "node:path";
import { describe, test } from "node:test";
import { fileURLToPath } from "node:url";
import { apkbuildSources, imageEntries, rootFacts, sandboxImage } from "../../../.github/scripts/image-sources.mjs";
import { parseBuildInfo, readCommitted } from "../../../.github/scripts/proxy-notices.mjs";
import { buildNotPassedImage, removeImage } from "./ai-stack.mjs";
import { copyBundle, imageLayers, makeDashboardTls, tlsHandshake } from "./lib.mjs";

const REPO = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const TAG = process.env.CG_TEST_IMAGE_TAG || "test";
const SOURCE = "https://github.com/AlmanInDaHouse/CyberGuard_Enterprise";
const DOC_DIR = "/usr/share/doc/cyberguard";
const HARDENED = ["--cap-drop", "ALL", "--security-opt", "no-new-privileges:true"];
/** The labels of §Data contracts §2 (SPEC-023 Amendment 2026-10-26, item 1). */
const OCI_LABELS = [
  "source",
  "revision",
  "version",
  "licenses",
  "title",
  "description",
  "url",
  "documentation",
  "vendor",
].map((k) => `org.opencontainers.image.${k}`);

const IMAGES = [
  { name: "ingest", uid: "1000", dockerfile: "services/ingest/Dockerfile" },
  { name: "api", uid: "1000", dockerfile: "services/api/Dockerfile" },
  { name: "ai", uid: "1000", dockerfile: "services/ai/Dockerfile" },
  { name: "dashboard", uid: "1000", dockerfile: "dashboard/Dockerfile" },
  { name: "proxy", uid: "10001", dockerfile: "deploy/docker/proxy/Dockerfile" },
];

const imageOf = (name) => `cyberguard-${name}:${TAG}`;
/** Code, styles and media a licence file's name pattern would otherwise match (`license.js`). */
const CODE_FILE =
  /\.(c|m)?[jt]sx?$|\.(json|map|node|css|scss|less|html?|sh|py|rb|go|rs|c|h|cc|cpp|hpp|wasm|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|otf|eot|gz|tgz|zip|flow|snap)$/i;

/** Runs `docker <args>`; returns its status and output. */
function docker(args, encoding = "utf8") {
  const r = spawnSync("docker", args, { encoding, maxBuffer: 64 * 1024 * 1024 });
  if (r.error) throw r.error;
  return r;
}

/** Runs `docker <args>` and returns its trimmed standard output, failing on a non-zero exit. */
function dockerOk(args) {
  const r = docker(args);
  assert.equal(r.status, 0, `docker ${args.join(" ")}\n${r.stdout}\n${r.stderr}`);
  return r.stdout.trim();
}

function inspect(image) {
  return JSON.parse(dockerOk(["image", "inspect", image]))[0];
}

/** A Dockerfile's stages: { from, name, lines } each, in order. */
function stages(dockerfile) {
  const out = [];
  for (const line of readFileSync(join(REPO, dockerfile), "utf8").split(/\r?\n/)) {
    if (/^\s*FROM\s/i.test(line)) {
      const words = line.trim().split(/\s+/).slice(1).filter((w) => !w.startsWith("--"));
      const as = words.findIndex((w) => w.toLowerCase() === "as");
      out.push({ from: words[0], name: as === -1 ? null : words[as + 1], lines: [] });
    } else if (out.length > 0) {
      out.at(-1).lines.push(line);
    }
  }
  return out;
}

/**
 * The base image of a Dockerfile's last stage, as its FROM line names it; for a last stage FROM
 * scratch, the base of the stage whose root filesystem it copies (SPEC-023 Amendment 2026-12-05).
 */
function lastBase(dockerfile) {
  const all = stages(dockerfile);
  const last = all.at(-1);
  if (last.from !== "scratch") return last.from;
  const copied = last.lines.map((l) => /^\s*COPY\s+--from=(\S+)\s+\/\s+\/\s*$/i.exec(l)?.[1]).find(Boolean);
  assert.ok(copied, `${dockerfile}: a last stage FROM scratch copies no stage's root`);
  return all.find((s) => s.name === copied).from;
}

/**
 * The packages each image keeps of its base's (SPEC-029 Amendment 2026-12-05, point 1), and
 * the files of npm, npx, Yarn and Corepack none of the Node images holds (point 2).
 */
const KEPT = {
  node: ["alpine-baselayout", "alpine-baselayout-data", "alpine-keys", "alpine-release", "busybox", "busybox-binsh", "ca-certificates-bundle", "libgcc", "libstdc++", "musl"],
  proxy: ["alpine-baselayout", "alpine-baselayout-data", "alpine-keys", "alpine-release", "busybox", "busybox-binsh", "ca-certificates-bundle", "mailcap", "musl"],
};
const NODE_TOOLS = /^(usr\/local\/lib\/node_modules(\/|$)|opt\/yarn-|usr\/local\/bin\/(npm|npx|yarn|yarnpkg|corepack)$)/;

/** An apk installed database's packages, each with its version, origin, licence and files. */
function apkPackages(text) {
  return text
    .replace(/\r\n?/g, "\n")
    .split(/\n\s*\n/)
    .filter((b) => b.trim() !== "")
    .map((block) => {
      const p = { files: [] };
      let dir = "";
      for (const line of block.split("\n")) {
        const [k, v] = [line.slice(0, 1), line.slice(2)];
        if (k === "P") p.name = v;
        else if (k === "V") p.version = v;
        else if (k === "o") p.origin = v;
        else if (k === "L") p.licence = v;
        else if (k === "F") dir = v;
        else if (k === "R") p.files.push(dir ? `${dir}/${v}` : v);
      }
      return p;
    });
}

/** An image's package database, read from it. */
const imageDatabase = (image) => apkPackages(dockerOk(["run", "--rm", "--user", "0", "--entrypoint", "cat", image, "/lib/apk/db/installed"]));

// Reads the manifests whose paths arrive on standard input; prints "<name> <version>" each.
const READ_MANIFESTS =
  'const fs=require("fs");const out=new Set();for(const f of fs.readFileSync(0,"utf8").split("\\n")){if(!f)continue;const m=JSON.parse(fs.readFileSync(f,"utf8"));if(m.name)out.add((m.name+" "+(m.version??"")).trimEnd())}process.stdout.write([...out].join("\\n"))';

/**
 * The third-party packages a Node image's node_modules holds, as "<name> <version>": each
 * package directory, found as a manifest right below a node_modules (or its @scope), by
 * find, which follows no link, so pnpm's store is listed once. CyberGuard's own left out.
 */
function installedPackages(image) {
  const r = docker([
    "run",
    "--rm",
    "-e",
    `CG_READ=${READ_MANIFESTS}`,
    "--entrypoint",
    "sh",
    image,
    "-c",
    "find /app/node_modules -name package.json | grep -E '/node_modules/(@[^/]+/)?[^/]+/package\\.json$' | node -e \"$CG_READ\"",
  ]);
  assert.equal(r.status, 0, r.stderr);
  return r.stdout.split("\n").filter((p) => p !== "" && !p.startsWith("@cyberguard/"));
}

/** Waits until a container's health check reports healthy; fails when it reports otherwise. */
async function healthy(id, timeoutMs = 120_000) {
  const start = Date.now();
  for (;;) {
    const status = dockerOk(["inspect", "-f", "{{.State.Health.Status}}", id]);
    if (status === "healthy") return;
    if (status === "unhealthy" || Date.now() - start > timeoutMs) {
      const logs = docker(["logs", "--tail", "40", id]);
      assert.fail(`container ${id} is ${status}\n${logs.stdout}\n${logs.stderr}`);
    }
    await new Promise((r) => setTimeout(r, 1000));
  }
}

/** The host port a container publishes `port` on. */
function hostPort(id, port) {
  const line = dockerOk(["port", id, `${port}/tcp`]).split(/\r?\n/)[0];
  return Number(line.slice(line.lastIndexOf(":") + 1));
}

function get(port, path, headers = {}, tls = null) {
  return new Promise((resolve, reject) => {
    const send = tls ? httpsRequest : request;
    const req = send({ host: "127.0.0.1", port, path, headers, ...tls }, (res) => {
      let body = "";
      res.setEncoding("utf8");
      res.on("data", (c) => {
        body += c;
      });
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body }));
    });
    req.on("error", reject);
    req.end();
  });
}

test("deploy_ac_001 (Dockerfiles): every base image is pinned by digest", () => {
  for (const { dockerfile } of IMAGES) {
    const stages = new Set();
    const lines = readFileSync(join(REPO, dockerfile), "utf8").split(/\r?\n/);
    const froms = lines.filter((l) => /^\s*FROM\s/i.test(l));
    assert.ok(froms.length > 0, `${dockerfile} has no FROM`);
    for (const line of froms) {
      const words = line.trim().split(/\s+/).slice(1);
      const image = words.find((w) => !w.startsWith("--"));
      const as = words.findIndex((w) => w.toLowerCase() === "as");
      // A stage built from an earlier stage names no base image, and scratch is no image
      // (SPEC-023 Amendment 2026-12-05).
      if (!stages.has(image) && image !== "scratch") {
        assert.match(image, /^[^\s@]+@sha256:[0-9a-f]{64}$/, `${dockerfile}: ${line.trim()}`);
      }
      if (as !== -1) stages.add(words[as + 1]);
    }
    // An image pulled otherwise is pinned too: a frontend named by a syntax directive, and an
    // image a COPY --from or a RUN --mount=from= names (a stage's name excepted).
    for (const line of lines) {
      const syntax = /^#\s*syntax\s*=\s*(\S+)/i.exec(line);
      if (syntax) assert.match(syntax[1], /@sha256:[0-9a-f]{64}$/, `${dockerfile}: ${line.trim()}`);
      for (const m of line.matchAll(/--(?:mount=[^\s]*?)?from=([^\s,]+)/gi)) {
        if (!stages.has(m[1])) {
          assert.match(m[1], /@sha256:[0-9a-f]{64}$/, `${dockerfile}: ${line.trim()}`);
        }
      }
    }
  }
});

for (const { name, uid, dockerfile } of IMAGES) {
  describe(`the ${name} image`, () => {
    const image = imageOf(name);

    test(`runs as uid ${uid}`, () => {
      assert.equal(dockerOk(["run", "--rm", "--entrypoint", "id", image, "-u"]), uid);
      assert.notEqual(inspect(image).Config.User, "");
    });

    test("carries LICENSE and NOTICE", () => {
      for (const file of ["LICENSE", "NOTICE"]) {
        const r = docker(["run", "--rm", "--entrypoint", "cat", image, `${DOC_DIR}/${file}`], "buffer");
        assert.equal(r.status, 0, `${file}: ${r.stderr}`);
        assert.ok(r.stdout.equals(readFileSync(join(REPO, file))), `${file} differs from the repository's`);
      }
    });

    test("carries THIRD-PARTY-NOTICES, naming its base image and each package it adds", () => {
      // SPEC-023 Amendment 2026-10-26, item 2 (debt #129).
      const r = docker(["run", "--rm", "--entrypoint", "cat", image, `${DOC_DIR}/THIRD-PARTY-NOTICES`]);
      assert.equal(r.status, 0, r.stderr);
      const lines = new Set(r.stdout.split("\n").map((l) => l.trimEnd()));
      assert.ok(lines.has(`Base image: ${lastBase(dockerfile)}`), "the notices name another base image");
      if (name === "proxy") {
        assert.ok(lines.has("The image adds no third-party package to its base image."));
        // SPEC-029 notices_ac_005: the image's notices are the committed file, which
        // proxy-notices.test.mjs holds to the render of the committed texts, then the section of
        // its operating-system packages (notices_ac_007, below); the built binary's modules are
        // the committed list's, and the notices name each.
        const committedFile = readFileSync(join(REPO, "deploy", "docker", "proxy", "THIRD-PARTY-NOTICES"), "utf8");
        assert.ok(r.stdout.startsWith(committedFile), "the image's notices do not begin with the committed file");
        assert.match(r.stdout.slice(committedFile.length), /^\n={78}\nThe operating-system packages the image holds: \d+,/);
        const info = docker(["run", "--rm", "--entrypoint", "caddy", image, "build-info"]);
        assert.equal(info.status, 0, info.stderr);
        const built = parseBuildInfo(info.stdout);
        const committed = readCommitted(join(REPO, "deploy", "docker", "proxy", "notices"));
        assert.equal(built.go, committed.go, "the binary's Go version is not the committed one");
        assert.deepEqual(
          built.modules.map((m) => `${m.path} ${m.version} ${m.sum}`),
          committed.modules.map((m) => `${m.path} ${m.version} ${m.sum}`),
          "the binary's modules are not the committed list's: run proxy-notices.mjs fetch",
        );
        for (const m of built.modules) assert.ok([...lines].some((l) => l.startsWith(`${m.path} ${m.version}: `)), `${m.path} ${m.version} is not named`);
        return;
      }
      const packages = installedPackages(image);
      assert.ok(packages.length > 0, "no package found in /app/node_modules");
      for (const pkg of packages) assert.ok(lines.has(pkg), `${pkg} is not named in the notices`);
    });

    test("carries the labels of §Data contracts §2, and no other of their prefix", () => {
      const labels = inspect(image).Config.Labels ?? {};
      assert.equal(labels["org.opencontainers.image.source"], SOURCE);
      assert.equal(labels["org.opencontainers.image.licenses"], "Apache-2.0");
      const version = labels["org.opencontainers.image.version"];
      assert.ok(version, "no version label");
      // The build's own version, not a base image's (Caddy's carries its own).
      if (process.env.CG_TEST_VERSION) assert.equal(version, process.env.CG_TEST_VERSION);
      const revision = labels["org.opencontainers.image.revision"];
      assert.ok(revision, "no revision label");
      if (process.env.CG_TEST_REVISION) assert.equal(revision, process.env.CG_TEST_REVISION);
      // SPEC-023 Amendment 2026-10-26, item 1 (debt #128).
      assert.equal(labels["org.opencontainers.image.title"], `CyberGuard ${name}`);
      const description = labels["org.opencontainers.image.description"] ?? "";
      const declaredDescription = /org\.opencontainers\.image\.description="([^"]+)"/.exec(readFileSync(join(REPO, dockerfile), "utf8"))?.[1];
      assert.ok(declaredDescription, `no description in ${dockerfile}`);
      assert.equal(description, declaredDescription);
      assert.match(description, /^CyberGuard's /);
      assert.ok(description.toLowerCase().includes(name), `the description names no ${name}: ${description}`);
      assert.equal(labels["org.opencontainers.image.url"], SOURCE);
      // A build that names no revision points at main's runbooks (debt #132, labels.test.mjs).
      assert.equal(
        labels["org.opencontainers.image.documentation"],
        `${SOURCE}/tree/${revision === "unknown" ? "main" : revision}/docs/operations`,
      );
      assert.equal(labels["org.opencontainers.image.vendor"], "The CyberGuard Authors");
      // Every label of the prefix is one of these nine, so a base image's label (Caddy's
      // title, description, URL, documentation and vendor) cannot remain beside them.
      const oci = Object.keys(labels).filter((k) => k.startsWith("org.opencontainers.image."));
      assert.deepEqual(oci.sort(), [...OCI_LABELS].sort());
    });

    test("has a health check", () => {
      const check = inspect(image).Config.Healthcheck?.Test ?? [];
      assert.ok(["CMD", "CMD-SHELL"].includes(check[0]), `health check: ${JSON.stringify(check)}`);
    });

    // SPEC-029 §Data contracts §3 and §4, its Amendment 2026-12-05 (notices_ac_007).
    const kept = KEPT[name === "proxy" ? "proxy" : "node"];

    test(`notices_ac_007: holds the ${kept.length} packages it keeps of its base's, and its notices name each with its version, origin and licence, and the image-sources asset for each under GPL, LGPL or MPL`, () => {
      const packages = imageDatabase(image);
      assert.deepEqual(packages.map((p) => p.name).sort(), [...kept].sort());
      const notices = dockerOk(["run", "--rm", "--entrypoint", "cat", image, `${DOC_DIR}/THIRD-PARTY-NOTICES`]).split("\n");
      const version = inspect(image).Config.Labels["org.opencontainers.image.version"];
      assert.ok(notices.includes(`The operating-system packages the image holds: ${packages.length}, as its package database,`));
      for (const p of packages) {
        const asks = /\b(A|L)?GPL|\bMPL/i.test(p.licence);
        const line = `${p.name} ${p.version}, origin ${p.origin}, licence ${p.licence}${asks ? `; its source: cyberguard-image-sources-${version}.tar` : ""}`;
        assert.ok(notices.includes(line), `not in the notices: ${line}`);
      }
      // The Node images' line on the base image's software (the Amendment's point 2).
      if (name !== "proxy") {
        assert.ok(notices.includes("The base image's software (Node.js and the Alpine Linux packages) is distributed as its publisher distributes"));
      }
    });

    test("notices_ac_007: shares no layer with its base image, and no layer holds a file of a removed package, nor npm, npx, Yarn or Corepack", () => {
      const base = lastBase(dockerfile);
      // Read first, which pulls the base where it is not yet in the store.
      const basePackages = imageDatabase(base);
      // The empty layer (an empty tar's digest, which an instruction that changes no file
      // leaves) holds nothing of the base's.
      const empty = `sha256:${createHash("sha256").update(Buffer.alloc(1024)).digest("hex")}`;
      const baseLayers = new Set(inspect(base).RootFS.Layers.filter((l) => l !== empty));
      assert.deepEqual(inspect(image).RootFS.Layers.filter((l) => baseLayers.has(l)), [], "a layer of the base image");
      const ownNames = new Set(imageDatabase(image).map((p) => p.name));
      const removed = new Map();
      for (const p of basePackages) {
        if (!ownNames.has(p.name)) for (const f of p.files) removed.set(f, p.name);
      }
      assert.ok(removed.size > 0, "no removed package's file");
      const layers = imageLayers(image);
      const names = layers.flatMap((l) => l.map((e) => e.name));
      // The reader read the layers: the files the image keeps are there.
      for (const f of ["bin/busybox", "lib/apk/db/installed", name === "proxy" ? "usr/bin/caddy" : "usr/local/bin/node"]) {
        assert.ok(names.includes(f), `${f} is in no layer`);
      }
      const held = names.filter((n) => removed.has(n)).map((n) => `${n} (${removed.get(n)})`);
      assert.deepEqual(held, [], "a removed package's file in a layer");
      // And every file of each package it keeps is in its layers (the CA bundle's among them).
      const present = new Set(names);
      const lost = imageDatabase(image).flatMap((p) => p.files.filter((f) => !present.has(f)).map((f) => `${f} (${p.name})`));
      assert.deepEqual(lost, [], "a kept package's file in no layer");
      if (name !== "proxy") assert.deepEqual(names.filter((n) => NODE_TOOLS.test(n)), [], "npm, Yarn or Corepack in a layer");
    });

    if (name !== "proxy") {
      test("its entry point, the base image's, runs node, of the version its environment names", () => {
        assert.deepEqual(inspect(image).Config.Entrypoint, ["docker-entrypoint.sh"]);
        const r = docker(["run", "--rm", ...HARDENED, image, "node", "-e", "process.stdout.write(process.version)"]);
        assert.equal(r.status, 0, r.stderr);
        assert.match(r.stdout, /^v22\./);
        assert.ok((inspect(image).Config.Env ?? []).includes(`NODE_VERSION=${r.stdout.slice(1)}`), "NODE_VERSION is not node's version");
      });
    }
  });
}

describe("the ingest image's files", () => {
  const image = imageOf("ingest");
  const sh = (script) => docker(["run", "--rm", "--entrypoint", "sh", image, "-c", script]);

  test("uid 1000 can write none of the rules, the playbooks or their schema", () => {
    const r = sh(
      'for p in /app $(find /app/rules /app/playbooks /app/schemas /app/playbooks-none); do if [ -w "$p" ]; then echo "$p"; fi; done; if touch /app/rules/x 2>/dev/null; then echo created; fi',
    );
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.stdout.trim(), "", `writable by uid 1000:\n${r.stdout}`);
    assert.equal(sh("ls /app/rules/windows | grep -q .").status, 0, "no rules in /app/rules/windows");
  });

  test("/app, the rules, the playbooks and their schema are owned by root", () => {
    const r = sh("find /app -maxdepth 0 ! -user 0; find /app/rules /app/playbooks /app/schemas /app/playbooks-none ! -user 0");
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.stdout.trim(), "", `not owned by root:\n${r.stdout}`);
  });

  test("/app/playbooks-none is an empty directory", () => {
    const r = sh("test -d /app/playbooks-none && ls -A /app/playbooks-none");
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.stdout.trim(), "");
  });

  test("/certs is owned by uid 1000, so a new volume there is writable", () => {
    const r = sh("stat -c %u /certs && touch /certs/probe");
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.stdout.trim(), "1000");
  });
});

describe("the api image's files", () => {
  const image = imageOf("api");
  const sh = (script, user) => docker(["run", "--rm", ...(user ? ["--user", user] : []), "--entrypoint", "sh", image, "-c", script]);

  // overview_ac_002 (SPEC-033 §Data contracts §1): the file the api reads at its start.
  test("overview_ac_002: the api image's release version", () => {
    const owner = sh("stat -c %u:%g /app/release-version");
    assert.equal(owner.status, 0, owner.stderr);
    assert.equal(owner.stdout.trim(), "0:0", "not owned by root");
    const write = sh("if [ -w /app/release-version ]; then echo writable; fi; if echo x >> /app/release-version 2>/dev/null; then echo appended; fi", "1000");
    assert.equal(write.status, 0, write.stderr);
    assert.equal(write.stdout.trim(), "", `writable by uid 1000:\n${write.stdout}`);
    const content = docker(["run", "--rm", "--entrypoint", "cat", image, "/app/release-version"]);
    assert.equal(content.status, 0, content.stderr);
    // The build's version and one newline: the label carries the same version.
    const version = inspect(image).Config.Labels["org.opencontainers.image.version"];
    if (process.env.CG_TEST_VERSION) assert.equal(version, process.env.CG_TEST_VERSION);
    assert.equal(content.stdout, `${version}\n`);
    assert.match(version, /^[0-9A-Za-z.+-]{1,64}$/);
  });
});

// SPEC-039 §Operational §12 and §13: one image, three commands, and what holds the AI back in it.
describe("the ai image's files", () => {
  const image = imageOf("ai");
  const node = (script, ...args) => docker(["run", "--rm", "--network", "none", ...HARDENED, image, "node", "--input-type=module", "-e", script, ...args]);

  test("publishes no port and runs the reader; the sender and the one-shot are beside it", () => {
    assert.equal(inspect(image).Config.ExposedPorts, undefined);
    assert.deepEqual(inspect(image).Config.Cmd, ["node", "dist/reader/index.js"]);
    const r = docker(["run", "--rm", "--entrypoint", "ls", image, "/app/dist/reader/index.js", "/app/dist/sender/index.js", "/app/dist/db/migrate.js", "/app/questions/triage-1.json", "/app/questions/triage-2.json", "/app/dist/words/words.json"]);
    assert.equal(r.status, 0, r.stderr);
  });

  // The daily check reads its events a day after the image starts: one that lacks them would say so then.
  test("the questions and the 12 events of the daily check are in it, and its code reads them", () => {
    const r = node(`const { loadQuestionSet, QUESTION_SET } = await import("/app/dist/message/index.js");
      const { loadDailyEvents } = await import("/app/dist/reader/daily.js");
      process.stdout.write(loadQuestionSet(QUESTION_SET).id + " " + loadDailyEvents().length);`);
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.stdout, "triage-2 12");
  });

  test("uid 1000 can write nothing of /app", () => {
    const r = docker(["run", "--rm", "--entrypoint", "sh", image, "-c", 'for p in $(find /app -path /app/node_modules -prune -o -print); do if [ -w "$p" ]; then echo "$p"; fi; done']);
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.stdout.trim(), "", `writable by uid 1000:\n${r.stdout}`);
  });

  test("triage_ac_020: its digest of the filter, the checker, the list, the message and the rating is the tree's, and its record is the tree's or none", () => {
    const own = node('const { ownDigests } = await import("/app/dist/evaluation/digests.js"); process.stdout.write(ownDigests().code_digest);');
    assert.equal(own.status, 0, own.stderr);
    // digests.ts's own rule, written again: the tree here has no build.
    const src = join(REPO, "services", "ai", "src");
    const code = ["filter", "closed", "message"].flatMap((dir) =>
      readdirSync(join(src, dir), { recursive: true }).map((f) => `${dir}/${f.replaceAll("\\", "/")}`).filter((f) => f.endsWith(".ts")));
    const digest = createHash("sha256");
    for (const file of [...code, "reader/rating.ts", "words/index.ts", "words/near.ts", "words/words.json"].sort()) {
      const text = readFileSync(join(src, file), "utf8").replaceAll("\r\n", "\n");
      digest.update(`${file}\n${Buffer.byteLength(text)}\n`).update(text);
    }
    assert.equal(own.stdout, digest.digest("hex"));
    const committed = join(REPO, "services", "ai", "evaluation.json");
    const carried = docker(["run", "--rm", "--entrypoint", "cat", image, "/app/evaluation.json"]);
    if (existsSync(committed)) assert.equal(carried.stdout, readFileSync(committed, "utf8"));
    else assert.notEqual(carried.status, 0, "the image carries a record that the tree has not");
  });

  test("triage_ac_020: with no record of its own the sender ends with its one line, whatever it is given", () => {
    const given = { CG_AI_TRIAGE_URL: "https://vendor.invalid/v1", CG_AI_TRIAGE_MODEL: "clef-test", CG_AI_TRIAGE_KEY: "a-key-of-the-tests", CG_AI_TRIAGE_CA_FILE: "",
      CG_AI_INVESTIGATOR_URL: "https://vendor.invalid/v1", CG_AI_INVESTIGATOR_MODEL: "clef-test", CG_AI_INVESTIGATOR_KEY: "a-key-of-the-tests" };
    // This version's own, with its record taken out where it has one.
    const without = buildNotPassedImage();
    try {
      const r = docker(["run", "--rm", "--network", "none", ...HARDENED, ...Object.entries(given).flatMap(([k, v]) => ["-e", `${k}=${v}`]), without, "node", "dist/sender/index.js"]);
      assert.equal(r.status, 1, r.stderr);
      assert.match(r.stderr, /^cg-ai-out: fatal: this version's AI has not passed its evaluation: it has no record\n$/);
    } finally {
      removeImage(without);
    }
  });
});

describe("the dashboard image", () => {
  const image = imageOf("dashboard");

  test("sets NEXT_TELEMETRY_DISABLED=1, PORT=3000 and HOSTNAME=0.0.0.0", () => {
    const env = inspect(image).Config.Env ?? [];
    for (const pair of ["NEXT_TELEMETRY_DISABLED=1", "PORT=3000", "HOSTNAME=0.0.0.0"]) {
      assert.ok(env.includes(pair), `${pair} not in ${JSON.stringify(env)}`);
    }
  });

  test("its command is Next's standalone server", () => {
    assert.deepEqual(inspect(image).Config.Cmd, ["node", "dashboard/server.js"]);
  });

  test("notices_ac_006: its notices name every package next vendors under dist/compiled, each with its texts or its licence's standard text", () => {
    // SPEC-029 §Data contracts §3. The build's next is the lockfile's, which the workspace's
    // install holds at the same version: this test walks that install's dist/compiled itself.
    const notices = docker(["run", "--rm", "--entrypoint", "cat", image, `${DOC_DIR}/THIRD-PARTY-NOTICES`]);
    assert.equal(notices.status, 0, notices.stderr);
    const text = notices.stdout;
    const lines = new Set(text.split("\n"));
    const version = installedPackages(image).find((p) => p.startsWith("next "))?.slice("next ".length);
    assert.ok(version, "no next in the image");
    const next = realpathSync(join(REPO, "dashboard", "node_modules", "next"));
    assert.equal(JSON.parse(readFileSync(join(next, "package.json"), "utf8")).version, version, "the workspace's next is not the image's");
    const compiled = join(next, "dist", "compiled");
    // An entry of the notices: from its header to the next rule.
    const all = text.split("\n");
    const entry = (rel) => {
      const at = all.indexOf(`next ${version}: dist/compiled/${rel}`);
      const end = all.findIndex((l, i) => i > at && l === "=".repeat(78));
      return all.slice(at, end === -1 ? undefined : end).join("\n");
    };
    let named = 0;
    const walk = (dir, rel) => {
      const entries = readdirSync(dir, { withFileTypes: true });
      const files = entries.filter((e) => e.isFile()).map((e) => e.name);
      const manifest = files.includes("package.json") ? JSON.parse(readFileSync(join(dir, "package.json"), "utf8")) : null;
      // A licence or notice file, as SPEC-023 Amendment 2026-10-26, item 2, names them.
      const licences = files.filter((f) => /licen[cs]e|copying|notice|copyright/i.test(f) && !CODE_FILE.test(f));
      if (typeof manifest?.name === "string" || (!manifest && licences.length > 0)) {
        named += 1;
        assert.ok(lines.has(`next ${version}: dist/compiled/${rel}`), `dist/compiled/${rel} is not named`);
        const own = entry(rel);
        for (const f of licences) {
          const body = readFileSync(join(dir, f), "utf8").replace(/\r\n?/g, "\n").trimEnd();
          assert.ok(own.includes(`--- ${f} ---\n${body}`), `the text of dist/compiled/${rel}/${f} is not given`);
          // MPL's scope: the package's own published source is named.
          if (/Mozilla Public License/i.test(body)) assert.match(own, /^Source: .+, the package's own published source: https:\/\/\S+ \(sha512-\S+\)$/m, `dist/compiled/${rel} names no source`);
        }
        if (licences.length === 0) {
          assert.match(own, /^The directory holds no licence file\. The text of \S+ follows at the end of this file\.$/m, `dist/compiled/${rel} is given no standard text`);
        }
      }
      for (const f of files.filter((n) => /\.(ttf|otf|woff2?|eot)$/i.test(n))) {
        const at = all.indexOf(`--- ${f}, a font under a licence of its own ---`);
        assert.ok(at > 0, `the font dist/compiled/${rel}/${f} is not named`);
        assert.match(all[at + 1], /^Licence: \S+, as its name table states it \(.+\) and the reviewed table records it$/);
      }
      for (const e of entries) if (e.isDirectory()) walk(join(dir, e.name), rel ? `${rel}/${e.name}` : e.name);
    };
    walk(compiled, "");
    assert.ok(named > 100, `only ${named} vendored packages found`);
    assert.match(text, new RegExp(`^The packages next ${version.replaceAll(".", "\\.")} vendors under its dist/compiled: ${named}\\.$`, "m"));
    // The standard texts the packages that hold no licence file need, and the font's.
    for (const id of ["Apache-2.0", "BSD-3-Clause", "CC0-1.0", "ISC", "MIT", "OFL-1.1"]) {
      const standard = readFileSync(join(REPO, ".github", "scripts", "licence-texts", `${id}.txt`), "utf8").trimEnd();
      assert.ok(text.includes(standard), `the standard text of ${id} is not given`);
    }
  });

  test("runs Next's standalone server read-only, and answers its health check", async () => {
    const id = dockerOk([
      "run",
      "-d",
      "--read-only",
      "--tmpfs",
      "/tmp",
      "--tmpfs",
      "/app/dashboard/.next/cache",
      ...HARDENED,
      "-e",
      "API_BASE_URL=http://127.0.0.1:9",
      "-p",
      "127.0.0.1::3000",
      image,
    ]);
    try {
      await healthy(id);
      const port = hostPort(id, 3000);
      const health = await get(port, "/api/health");
      assert.equal(health.status, 200);
      assert.deepEqual(JSON.parse(health.body), { status: "ok" });
      const login = await get(port, "/login");
      assert.equal(login.status, 200);
      assert.match(String(login.headers["content-security-policy"]), /'nonce-[^']+'/);
      // The optimiser's route is off (SPEC-023 Amendment 2026-10-26, item 3): with it on, a
      // request for an image of a size it serves would be fetched and answered otherwise.
      const optimised = await get(port, "/_next/image?url=%2Fapi%2Fhealth&w=64&q=75");
      assert.equal(optimised.status, 404);
    } finally {
      docker(["rm", "-f", "-v", id]);
    }
  });

  test("carries no image-processing library", () => {
    // SPEC-023 Amendment 2026-10-26, item 3 (debt #129): no package of that name below
    // /app/node_modules, which holds Next, and no directory or link of that name anywhere in
    // the image's filesystem.
    const packages = installedPackages(image);
    assert.ok(packages.some((p) => p.startsWith("next ")), "Next is not found in /app/node_modules");
    assert.deepEqual(
      packages.filter((p) => /^(sharp|@img\/[^ ]+) /.test(`${p} `)),
      [],
    );
    // As root, which reads every directory, so that find's exit says it searched them all.
    const r = docker([
      "run",
      "--rm",
      "--user",
      "0",
      "--entrypoint",
      "find",
      image,
      "/",
      "-xdev",
      "(",
      "-type",
      "d",
      "-o",
      "-type",
      "l",
      ")",
      "(",
      "-name",
      "sharp",
      "-o",
      "-name",
      "@img",
      ")",
      "-print",
    ]);
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.stdout.trim(), "");
  });

  test("carries no TypeScript compiler", () => {
    // SPEC-023 Amendment 2026-12-08 (debt #133): no typescript package below /app/node_modules,
    // and no directory or link node_modules/typescript anywhere in the image's filesystem, pnpm's
    // link in .pnpm/node_modules among them. Next's own modules for TypeScript
    // (next/dist/lib/typescript, next/dist/server/typescript) are code of next, and stay. The run
    // above, read-only, is the proof that the standalone server works without it.
    const packages = installedPackages(image);
    assert.ok(packages.some((p) => p.startsWith("next ")), "Next is not found in /app/node_modules");
    assert.deepEqual(
      packages.filter((p) => p.startsWith("typescript ")),
      [],
    );
    // As root, which reads every directory, so that find's exit says it searched them all.
    const r = docker([
      "run",
      "--rm",
      "--user",
      "0",
      "--entrypoint",
      "find",
      image,
      "/",
      "-xdev",
      "-path",
      "*/node_modules/typescript",
      "-print",
    ]);
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.stdout.trim(), "");
  });

  test("refuses an empty API_BASE_URL with one line, exit 1", () => {
    const r = docker(["run", "--rm", ...HARDENED, "-e", "API_BASE_URL=", image]);
    assert.equal(r.status, 1, `${r.stdout}\n${r.stderr}`);
    const lines = r.stderr.trim().split(/\r?\n/);
    assert.equal(lines.length, 1, r.stderr);
    assert.match(lines[0], /^cg-dashboard: fatal: invalid configuration: API_BASE_URL: .+$/);
  });
});

describe("the proxy image", () => {
  const image = imageOf("proxy");

  for (const mode of ["provided", "internal"]) {
    test(`deploy_ac_019: ${mode} TLS refuses absent/uncovered SNI independently of HTTP (#134)`, async () => {
      const dir = copyBundle();
      makeDashboardTls(dir, "cg.example.test", ["covered.example.test"]);
      // The isolated image fixture's key must be readable by uid 10001.
      chmodSync(join(dir, "tls/dashboard.key"), 0o644);
      const id = dockerOk(["run", "-d", "--read-only", "--tmpfs", "/tmp", "-v", "/data", "-v", "/config",
        ...HARDENED, "-v", `${join(dir, "tls")}:/etc/caddy/tls:ro`, "-e", "CG_DASHBOARD_HOSTNAME=cg.example.test",
        "-e", `CG_TLS_MODE=${mode}`, "-e", "CG_HTTPS_PORT=443", "-p", "127.0.0.1::8443", image]);
      try {
        await healthy(id);
        const port = hostPort(id, 8443);
        assert.equal(await tlsHandshake(port, "cg.example.test"), true);
        assert.equal(await tlsHandshake(port, ""), false, "no SNI");
        assert.equal(await tlsHandshake(port, "uncovered.example.test"), false, "uncovered SNI");
        if (mode === "provided") {
          assert.equal(await tlsHandshake(port, "covered.example.test"), true);
          const other = await get(port, "/login", { Host: "covered.example.test" },
            { servername: "covered.example.test", rejectUnauthorized: false });
          assert.equal(other.status, 421);
          assert.equal(other.body, "");
          assert.equal(other.headers["strict-transport-security"], undefined);
        }
        assert.equal(await tlsHandshake(port, "cg.example.test"), true, "listener still available");
      } finally {
        docker(["rm", "-f", "-v", id]);
      }
    });
  }

  test("its Caddy binary carries no file capability, and runs with every capability dropped", () => {
    // The image holds no getcap (SPEC-029 Amendment 2026-12-05): the binary's extended
    // attributes are read from each layer that holds it.
    const held = imageLayers(image).flatMap((l) => l.filter((e) => e.name === "usr/bin/caddy"));
    assert.ok(held.length > 0, "no layer holds usr/bin/caddy");
    for (const e of held) assert.deepEqual(Object.keys(e.xattrs).filter((k) => k.startsWith("security.capability")), [], "a file capability");
    const r = docker(["run", "--rm", ...HARDENED, image, "caddy", "version"]);
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`);
  });

  test("/data and /config are owned by uid 10001", () => {
    assert.equal(dockerOk(["run", "--rm", "--entrypoint", "stat", image, "-c", "%u", "/data", "/config"]), "10001\n10001");
  });

  test("answers its health check, redirects HTTP to HTTPS on the published port, and answers HTTPS with HSTS and no HTTP/3 advertised", async () => {
    const id = dockerOk([
      "run",
      "-d",
      "--read-only",
      "--tmpfs",
      "/tmp",
      // The bundle's named volumes proxy_data and proxy_config, here anonymous ones.
      "-v",
      "/data",
      "-v",
      "/config",
      ...HARDENED,
      "-e",
      "CG_DASHBOARD_HOSTNAME=cg.example.test",
      "-e",
      "CG_TLS_MODE=internal",
      "-e",
      "CG_HTTPS_PORT=4443",
      "-p",
      "127.0.0.1::8080",
      "-p",
      "127.0.0.1::8443",
      image,
    ]);
    try {
      await healthy(id);
      const res = await get(hostPort(id, 8080), "/incidents?x=1", { Host: "cg.example.test" });
      assert.equal(res.status, 308);
      assert.equal(res.headers.location, "https://cg.example.test:4443/incidents?x=1");
      // No dashboard behind it here, so the answer is an error, with HSTS all the same, and
      // no HTTP/3 advertised: the compose publishes TCP alone.
      const tls = await get(
        hostPort(id, 8443),
        "/login",
        { Host: "cg.example.test" },
        { servername: "cg.example.test", rejectUnauthorized: false },
      );
      assert.equal(tls.headers["strict-transport-security"], "max-age=31536000");
      assert.equal(tls.headers["alt-svc"], undefined);
      // The dashboard's hostname in another letter case is the dashboard's; any other host
      // is answered 421, with no body and no HSTS (the second Amendment 2026-10-26, item 5).
      const upper = await get(
        hostPort(id, 8443),
        "/login",
        { Host: "CG.EXAMPLE.TEST" },
        { servername: "cg.example.test", rejectUnauthorized: false },
      );
      assert.notEqual(upper.status, 421);
      assert.equal(upper.headers["strict-transport-security"], "max-age=31536000");
      const other = await get(
        hostPort(id, 8443),
        "/login",
        { Host: "other.example.test" },
        { servername: "cg.example.test", rejectUnauthorized: false },
      );
      assert.equal(other.status, 421);
      assert.equal(other.body, "");
      assert.equal(other.headers["strict-transport-security"], undefined);
    } finally {
      docker(["rm", "-f", "-v", id]);
    }
  });
});

// SPEC-029 §Data contracts §4: the image-sources asset reads each APKBUILD with the pinned base
// image's shell, abuild's build variables set, in a container with no network.
describe("the image-sources asset's reading of an APKBUILD", () => {
  test("gives its source and sha512sums as abuild reads them, with no network", () => {
    const lines = [
      "pkgname=x",
      "pkgver=1.0",
      "pkgrel=0",
      'source="https://example.test/x-$pkgver.tar.gz x-$CARCH.patch"',
      'if wget -q -T 5 -O /dev/null https://example.org/ 2>/dev/null; then source="reached-the-network"; fi',
      'if touch /aports/written 2>/dev/null; then source="wrote-its-directory"; fi',
      'sha512sums="',
      `${"a".repeat(128)}  x-1.0.tar.gz`,
      `${"b".repeat(128)}  x-x86_64.patch`,
      '"',
      "",
    ];
    const { sources, sums } = apkbuildSources(lines.join("\n"), sandboxImage());
    assert.deepEqual(sources, ["https://example.test/x-1.0.tar.gz", "x-x86_64.patch"]);
    assert.equal(sums.get("x-1.0.tar.gz"), "a".repeat(128));
    assert.equal(sums.get("x-x86_64.patch"), "b".repeat(128));
  });
});

describe("the image-sources check's reading of a pushed image", () => {
  test("reads each image's package database and Alpine release from a container never started, as the release's check reads a pushed one", () => {
    for (const { name } of IMAGES) {
      const read = rootFacts(imageEntries(imageOf(name), { pull: false }));
      assert.deepEqual(read.packages.map((p) => `${p.name} ${p.version}`).sort(), imageDatabase(imageOf(name)).map((p) => `${p.name} ${p.version}`).sort());
      assert.match(read.branch, /^3\.2[34]-stable$/);
    }
    assert.equal(dockerOk(["ps", "-a", "--filter", `ancestor=${imageOf("api")}`, "--filter", "status=created", "-q"]), "", "a created container was left");
  });
});
