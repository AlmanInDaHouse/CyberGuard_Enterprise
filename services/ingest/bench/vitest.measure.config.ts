import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

// The sizing note's elevated measurements, r and #61 (docs/product/sizing-note.md), and SPEC-031's
// cost of the suppressions, which the suite does not run: vitest.config.ts includes test/ alone.
// One file at a time, from services/ingest, with Docker up; r and #61 in an elevated terminal,
// with a release agent built:
//   ./node_modules/.bin/vitest run --config bench/vitest.measure.config.ts bench/measure/<file>
// The backends are the suite's (test/global-setup.ts), and so are the helpers the files import.
export default defineConfig({
  root: fileURLToPath(new URL("..", import.meta.url)),
  test: {
    environment: "node",
    include: ["bench/measure/**/*.test.ts"],
    globalSetup: ["./test/global-setup.ts"],
    // Each file sets its own timeout (r: its window and 5 minutes; #61: an hour).
    testTimeout: 3_600_000,
    hookTimeout: 180_000,
    pool: "forks",
    fileParallelism: false,
  },
});
