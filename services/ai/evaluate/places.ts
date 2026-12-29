/**
 * Where the tool's files may be: outside every clone of a repository, since this one is public (SPEC-039
 * Amendment 2026-12-29, points 5 and 10).
 */
import { existsSync, realpathSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { Refusal } from "./refusal.js";

/** The whole path, behind any link, of `path` or of the nearest folder above it that exists. */
function real(path: string): string {
  let at = resolve(path);
  while (!existsSync(at)) {
    // A drive that is not there has nothing above it.
    if (dirname(at) === at) return at;
    at = dirname(at);
  }
  return realpathSync.native(at);
}

/** Refuses a place inside a clone of any repository, a worktree too: its folder holds `.git`. */
export function outsideRepositories(path: string, what: string): string {
  for (let at = real(path); ; at = dirname(at)) {
    if (existsSync(join(at, ".git"))) throw new Refusal(`${what} is inside a repository`);
    if (dirname(at) === at) return resolve(path);
  }
}
