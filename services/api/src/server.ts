import type { AddressInfo } from "node:net";
import { pino } from "pino";
import { buildApp } from "./app.js";
import { type Config, ConfigError } from "./config.js";
import { runMigrations } from "./db/migrate.js";
import { ReleaseVersionError, readReleaseVersion } from "./release-version.js";
import type { SealedLog } from "./sealed.js";
import { buildServices } from "./services.js";

/** A running api server: the base URL and a close handle. */
export interface ApiServer {
  url: string;
  close(): Promise<void>;
}

/** What a test passes the start: the directory the release version file is read from, the
 *  process's working directory by default, and the start's log, pino at API_LOG_LEVEL by
 *  default. */
export interface StartOptions {
  releaseVersionDir?: string;
  log?: SealedLog;
}

/** The one line a failed start prints after `cg-api: fatal: `: a refused variable's or a refused
 *  release version file's own message, else the error as text (SPEC-023 §Operational §2; SPEC-033
 *  §Operational §3). */
export function startFatalLine(e: unknown): string {
  return e instanceof ConfigError || e instanceof ReleaseVersionError ? e.message : String(e);
}

/**
 * Start the SPEC-008 api server: read the release version file (SPEC-033 §Operational §3)
 * before anything is migrated or opened, so that a refusal leaves nothing open; optionally
 * apply the api-owned migrations (API_RUN_MIGRATIONS), wire the services, and listen on a
 * user-facing HTTP port bound to API_BIND_HOST (default loopback; a container needs a
 * non-loopback bind such as 0.0.0.0). Plain HTTP at the app layer — TLS termination is a
 * deployment concern.
 */
export async function startApi(config: Config, options: StartOptions = {}): Promise<ApiServer> {
  const log = options.log ?? pino({ name: "api-boot", level: config.API_LOG_LEVEL });
  const releaseVersion = await readReleaseVersion(options.releaseVersionDir ?? process.cwd());
  if (releaseVersion === null) log.warn({}, "release_version_absent");
  else log.info({ version: releaseVersion }, "release_version");
  const bindHost = config.API_BIND_HOST;
  if (config.API_RUN_MIGRATIONS) {
    await runMigrations(config);
  }
  const services = await buildServices(config, log, releaseVersion);
  try {
    const app = buildApp(services, { level: config.API_LOG_LEVEL });
    await app.listen({ host: bindHost, port: config.API_PORT });
    const port = (app.server.address() as AddressInfo).port;
    app.log.info({ port }, "api listening");
    return {
      url: `http://${bindHost}:${port}`,
      async close() {
        await app.close();
        await services.close();
      },
    };
  } catch (err) {
    await services.close();
    throw err;
  }
}
