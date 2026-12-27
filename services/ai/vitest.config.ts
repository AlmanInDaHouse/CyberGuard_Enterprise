import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    projects: [
      {
        // SPEC-038's criteria and the sender's: no network but the loopback, and no store.
        test: {
          name: "alone",
          environment: "node",
          include: ["test/filter/**/*.test.ts", "test/sender/**/*.test.ts"],
          testTimeout: 120_000,
          pool: "forks",
        },
      },
    ],
  },
});
