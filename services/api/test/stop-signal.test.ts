import { spawn } from "node:child_process";
import { once } from "node:events";
import { type AddressInfo, connect, createServer } from "node:net";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";

// A stop of the api, as `docker compose stop` sends it: the program takes SIGTERM, refuses new
// connections, answers the request in flight and exits 0. Seen without it in the lab of
// 2026-12-20: the container ended with 137, killed at the end of Docker's 10 s.

const PACKAGE_DIR = join(dirname(fileURLToPath(import.meta.url)), "..");

/** A port on 127.0.0.1 that was free a moment ago. */
async function freePort(): Promise<number> {
  const server = createServer().listen({ host: "127.0.0.1", port: 0 });
  await once(server, "listening");
  const { port } = server.address() as AddressInfo;
  server.close();
  return port;
}

async function until(what: string, holds: () => boolean | Promise<boolean>): Promise<void> {
  const begun = Date.now();
  while (!(await holds())) {
    if (Date.now() - begun > 60_000) throw new Error(`not within 60 s: ${what}`);
    await new Promise((r) => setTimeout(r, 50));
  }
}

const reachable = (url: string) =>
  fetch(url).then(
    () => true,
    () => false,
  );

// Windows has no SIGTERM: a kill there ends the process at once, handler or not.
test.skipIf(process.platform === "win32")(
  "SIGTERM: the request in flight is answered, new connections are refused and the api exits 0",
  async () => {
    const config: Config = inject("apiConfig");
    const port = await freePort();
    const env = Object.fromEntries(
      Object.entries(process.env).filter(([k]) => !k.startsWith("API_")),
    );
    const child = spawn(process.execPath, ["--import", "tsx", "src/index.ts"], {
      cwd: PACKAGE_DIR,
      env: {
        ...env,
        API_PG_URL: config.API_PG_URL,
        API_REDIS_URL: config.API_REDIS_URL,
        API_CH_URL: config.API_CH_URL,
        API_CH_USER: config.API_CH_USER,
        API_CH_PASSWORD: config.API_CH_PASSWORD,
        API_CH_DB: config.API_CH_DB,
        API_DB_ENC_PASSPHRASE: config.API_DB_ENC_PASSPHRASE,
        API_FORENSIC_PASSPHRASE: config.API_FORENSIC_PASSPHRASE,
        API_PORT: String(port),
      },
    });
    let stderr = "";
    child.stderr.setEncoding("utf8").on("data", (d: string) => {
      stderr += d;
    });
    child.stdout.resume();
    try {
      const health = `http://127.0.0.1:${port}/health`;
      await until("the api answers", async () => {
        if (child.exitCode !== null) throw new Error(`the api did not start: ${stderr}`);
        return reachable(health);
      });

      // A sign-in whose body has not all arrived when the signal does.
      const body = JSON.stringify({ email: "nobody@example.test", password: "x", totp: "0" });
      const request = connect(port, "127.0.0.1").setEncoding("utf8");
      let answer = "";
      request.on("data", (d: string) => {
        answer += d;
      });
      request.on("error", () => {});
      await once(request, "connect");
      request.write(
        `POST /v1/auth/login HTTP/1.1\r\nHost: api\r\nContent-Type: application/json\r\nContent-Length: ${body.length}\r\n\r\n${body.slice(0, 10)}`,
      );
      await new Promise((r) => setTimeout(r, 500));

      child.kill("SIGTERM");
      await until("new connections are refused", async () => !(await reachable(health)));
      expect(child.exitCode, stderr).toBeNull();
      request.write(body.slice(10));
      await until("the api ends", () => child.exitCode !== null || child.signalCode !== null);

      expect(answer).toMatch(/^HTTP\/1\.1 4\d\d /);
      expect({ code: child.exitCode, signal: child.signalCode }, stderr).toEqual({
        code: 0,
        signal: null,
      });
      expect(stderr).toBe("cg-api: SIGTERM received, shutting down\n");
    } finally {
      child.kill("SIGKILL");
    }
  },
);
