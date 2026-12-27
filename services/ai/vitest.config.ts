import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    projects: [
      {
        // SPEC-038's criteria and the sender's: no network but the loopback, and no store.
        test: {
          name: "alone",
          environment: "node",
          include: [
            "test/filter/**/*.test.ts",
            "test/sender/**/*.test.ts",
            "test/reader/**/*.test.ts",
          ],
          testTimeout: 120_000,
          pool: "forks",
        },
      },
      {
        // SPEC-039's criteria that need PostgreSQL and ClickHouse: containers started once for the
        // project, and one file at a time.
        test: {
          name: "stores",
          environment: "node",
          include: ["test/stores/**/*.test.ts"],
          globalSetup: ["./test/stores/global-setup.ts"],
          testTimeout: 120_000,
          hookTimeout: 180_000,
          pool: "forks",
          fileParallelism: false,
        },
      },
    ],
  },
});
