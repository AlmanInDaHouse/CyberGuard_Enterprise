import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = join(dirname(fileURLToPath(import.meta.url)), "..");

/** @type {import('next').NextConfig} */
const nextConfig = {
  // We lint with Biome (ts-ci `check-dashboard`, mirroring `check-api`), not ESLint,
  // so Next's build-time ESLint pass is disabled. Type errors still fail the build.
  eslint: { ignoreDuringBuilds: true },
  // The repo is a pnpm workspace; pin the file-tracing root to the monorepo root so
  // Next does not mis-infer it from an unrelated lockfile elsewhere on the machine.
  outputFileTracingRoot: repoRoot,
  // The image runs Next's standalone server (SPEC-023 §Data contracts §2); with the tracing
  // root above it is .next/standalone/dashboard/server.js. Its tree links the pnpm store
  // with symbolic links, which Windows refuses to an unprivileged process, so a Windows
  // checkout builds without it; the image and CI build on Linux.
  output: process.platform === "win32" ? undefined : "standalone",
  // The dashboard renders no optimised image, and its image carries no image-processing
  // library (sharp is left out of the install, SPEC-023 Amendment 2026-10-26, item 3): the
  // optimiser's route, /_next/image, answers 404.
  images: { unoptimized: true },
  // The standalone server's trace reaches Next's configuration loader, which can transpile a
  // next.config.ts and so resolves typescript; this configuration is .mjs, and the standalone
  // server reads the one its build wrote into server.js. The image carries no TypeScript
  // compiler (SPEC-023 Amendment 2026-12-08, debt #133): left out of the trace of the server
  // ("next-server", which "**" names) and of every route, the package and pnpm's link to it.
  // The build's own install keeps it: `next build` type-checks the dashboard.
  outputFileTracingExcludes: {
    "**": ["**/node_modules/typescript", "**/node_modules/typescript/**"],
  },
};

export default nextConfig;
