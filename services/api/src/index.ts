import { loadConfig } from "./config.js";
import { startApi, startFatalLine } from "./server.js";

// SPEC-023 §Operational §2: the configuration is read inside the promise, so a refused
// value reaches the one line that names its variable, not an uncaught exception; a refused
// release version file reaches its own line (SPEC-033 §Operational §3).
Promise.resolve()
  .then(() => startApi(loadConfig()))
  .catch((e: unknown) => {
    process.stderr.write(`cg-api: fatal: ${startFatalLine(e)}\n`);
    process.exit(1);
  });
