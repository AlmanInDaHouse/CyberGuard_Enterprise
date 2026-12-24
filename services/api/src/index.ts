import { loadConfig } from "./config.js";
import { startApi, startFatalLine } from "./server.js";

async function main(): Promise<void> {
  const server = await startApi(loadConfig());

  // A stop refuses new connections, answers the requests in flight and closes the stores. In
  // its container the api is PID 1, which a signal without a handler does not end: Docker would
  // wait out its grace period and kill it, those requests with it.
  const shutdown = async (signal: string) => {
    process.stderr.write(`cg-api: ${signal} received, shutting down\n`);
    try {
      await server.close();
      process.exit(0);
    } catch (e) {
      process.stderr.write(`cg-api: shutdown error: ${String(e)}\n`);
      process.exit(1);
    }
  };
  for (const signal of ["SIGINT", "SIGTERM"] as const) {
    process.once(signal, () => void shutdown(signal));
  }
}

// SPEC-023 §Operational §2: the configuration is read inside the promise, so a refused
// value reaches the one line that names its variable, not an uncaught exception; a refused
// release version file reaches its own line (SPEC-033 §Operational §3).
main().catch((e: unknown) => {
  process.stderr.write(`cg-api: fatal: ${startFatalLine(e)}\n`);
  process.exit(1);
});
