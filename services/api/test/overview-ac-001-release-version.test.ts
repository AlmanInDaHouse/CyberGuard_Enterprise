import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { type ApiServer, startApi } from "../src/server.js";
import { seedSession } from "./helpers/db.js";

// overview_ac_001 — SPEC-033 §Data contracts §1 and §Operational §3: the api reads
// `<cwd>/release-version` once, at its start, before it migrates or builds a client. A file
// holding `1.2.3` and its newline is loaded and logged; a file over 65 bytes, an empty one, one
// holding a space and one of two lines each stop `startApi` with `release version: <reason>`
// before any client is built, and the program prints `cg-api: fatal: release version: <reason>`
// and exits 1; an absent file starts the api, logs `release_version_absent` at `warn`, and the
// overview answers `release_version: null` and `versions: null`.

const PACKAGE_DIR = join(dirname(fileURLToPath(import.meta.url)), "..");
const ORG = `overview-001-${globalThis.crypto.randomUUID().slice(0, 8)}`;

let config: Config;
const dirs: string[] = [];
const closers: (() => Promise<void>)[] = [];

interface Logged {
  level: "info" | "warn";
  obj: Record<string, unknown>;
  msg: string;
}

function recorder(): { log: { info: Logger; warn: Logger }; lines: Logged[] } {
  const lines: Logged[] = [];
  return {
    lines,
    log: {
      info: (obj, msg) => lines.push({ level: "info", obj, msg }),
      warn: (obj, msg) => lines.push({ level: "warn", obj, msg }),
    },
  };
}
type Logger = (obj: Record<string, unknown>, msg: string) => void;

/** A directory holding `release-version` with `content`, or none when `content` is null. */
function dirWith(content: string | Buffer | null): string {
  const dir = mkdtempSync(join(tmpdir(), "cg-overview-001-"));
  dirs.push(dir);
  if (content !== null) writeFileSync(join(dir, "release-version"), content);
  return dir;
}

/** A port on 127.0.0.1 that was bound a moment ago and is closed now: it refuses. */
function closedPort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.once("error", reject);
    server.listen({ host: "127.0.0.1", port: 0 }, () => {
      const { port } = server.address() as AddressInfo;
      server.close(() => resolve(port));
    });
  });
}

async function start(dir: string): Promise<{ api: ApiServer; lines: Logged[] }> {
  const { log, lines } = recorder();
  const api = await startApi(config, { releaseVersionDir: dir, log });
  closers.push(() => api.close());
  return { api, lines };
}

async function overviewOf(api: ApiServer): Promise<{ status: number; body: unknown }> {
  const token = `tok-overview-001-${globalThis.crypto.randomUUID()}`;
  await seedSession(config, {
    token,
    userId: globalThis.crypto.randomUUID(),
    role: "viewer",
    orgId: ORG,
  });
  const res = await fetch(`${api.url}/v1/overview`, { headers: { cookie: `cgsess=${token}` } });
  return { status: res.status, body: res.status === 200 ? await res.json() : undefined };
}

beforeAll(() => {
  config = inject("apiConfig");
});
afterAll(async () => {
  for (const close of closers) await close();
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
});

describe("overview_ac_001 — the release version at the api's start", () => {
  test("a file holding 1.2.3 and its newline is loaded and logged, and the overview answers it", async () => {
    const { api, lines } = await start(dirWith("1.2.3\n"));
    expect(lines).toContainEqual({
      level: "info",
      obj: { version: "1.2.3" },
      msg: "release_version",
    });
    expect(lines.some((l) => l.msg === "release_version_absent")).toBe(false);
    const { status, body } = await overviewOf(api);
    expect(status).toBe(200);
    expect((body as { agents: { release_version: string } }).agents.release_version).toBe("1.2.3");
  });

  test("an absent file starts the api, logs release_version_absent at warn, and the overview answers null", async () => {
    const { api, lines } = await start(dirWith(null));
    expect(lines.filter((l) => l.msg === "release_version_absent")).toEqual([
      { level: "warn", obj: {}, msg: "release_version_absent" },
    ]);
    const { status, body } = await overviewOf(api);
    expect(status).toBe(200);
    expect((body as { agents: unknown }).agents).toMatchObject({
      release_version: null,
      versions: null,
    });
  });

  test.each([
    ["over 65 bytes", `${"1".repeat(65)}\n`],
    ["empty", ""],
    ["holding a space", "1.2.3 \n"],
    ["of two lines", "1.2.3\n1.2.4\n"],
  ])(
    "a file %s stops startApi with release version: <reason>, before any client is built",
    async (_n, content) => {
      // Every store unreachable, and the migrations asked for: a start that built a client or
      // migrated before reading the file would fail on the store instead.
      const port = await closedPort();
      const unreachable: Config = {
        ...config,
        API_PG_URL: `postgres://u:p@127.0.0.1:${port}/db`,
        API_REDIS_URL: `redis://127.0.0.1:${port}`,
        API_CH_URL: `http://127.0.0.1:${port}`,
        API_RUN_MIGRATIONS: true,
      };
      const { log, lines } = recorder();
      const started = Date.now();
      const failed = await startApi(unreachable, {
        releaseVersionDir: dirWith(content),
        log,
      }).then(
        (api) => {
          closers.push(() => api.close());
          return null;
        },
        (e: unknown) => e,
      );
      expect(failed).toBeInstanceOf(Error);
      expect((failed as Error).message).toMatch(/^release version: \S/);
      expect((failed as Error).message).not.toContain("\n");
      expect(Date.now() - started).toBeLessThan(2000);
      expect(lines).toEqual([]);
    },
  );

  test("the program prints cg-api: fatal: release version: <reason> and exits 1", () => {
    const dir = dirWith("1.2.3\n1.2.4\n");
    const loader = pathToFileURL(join(PACKAGE_DIR, "node_modules", "tsx", "dist", "loader.mjs"));
    const env = Object.fromEntries(
      Object.entries(process.env).filter(([k]) => !k.startsWith("API_")),
    );
    const r = spawnSync(
      process.execPath,
      ["--import", loader.href, join(PACKAGE_DIR, "src", "index.ts")],
      {
        cwd: dir,
        env: {
          ...env,
          API_PG_URL: "postgres://u:p@127.0.0.1:1/db",
          API_REDIS_URL: "redis://127.0.0.1:1",
          API_CH_URL: "http://127.0.0.1:1",
          API_DB_ENC_PASSPHRASE: config.API_DB_ENC_PASSPHRASE,
          API_FORENSIC_PASSPHRASE: config.API_FORENSIC_PASSPHRASE,
          API_RUN_MIGRATIONS: "true",
          API_LOG_LEVEL: "warn",
        },
        encoding: "utf8",
        timeout: 60_000,
      },
    );
    expect(r.status, r.stderr).toBe(1);
    expect(r.stderr.trim().split("\n")).toEqual([
      expect.stringMatching(/^cg-api: fatal: release version: \S/),
    ]);
  });
});
