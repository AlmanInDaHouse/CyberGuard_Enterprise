import { open } from "node:fs/promises";
import { join } from "node:path";

/**
 * SPEC-033 §Data contracts §1 and §Operational §3 — the release version file: the build's
 * `CG_VERSION` and one newline, written at the api image's build to `/app/release-version`,
 * owned by root and not writable by the api's process. The api reads `<cwd>/release-version`
 * once, at its start, before it migrates or opens a client. An absent file is the api run from
 * source, which starts with no version; a file over 65 bytes, or whose content, its one final
 * newline removed, is not 1 to 64 characters of `[0-9A-Za-z.+-]`, stops the start.
 */

export const RELEASE_VERSION_FILE = "release-version";
/** A version of 64 characters and its newline. */
const MAX_BYTES = 65;
const VERSION = /^[0-9A-Za-z.+-]{1,64}$/;

/** A release version file the start refuses; its message is the start's one fatal line. */
export class ReleaseVersionError extends Error {
  constructor(reason: string) {
    super(`release version: ${reason}`);
    this.name = "ReleaseVersionError";
  }
}

/** The version in `<dir>/release-version`, or null when the file is absent. Reads at most one
 *  byte past the bound, whatever the file's size. */
export async function readReleaseVersion(dir: string): Promise<string | null> {
  const path = join(dir, RELEASE_VERSION_FILE);
  let bytes: Buffer;
  try {
    const file = await open(path, "r");
    try {
      const buffer = Buffer.alloc(MAX_BYTES + 1);
      const { bytesRead } = await file.read(buffer, 0, buffer.length, 0);
      bytes = buffer.subarray(0, bytesRead);
    } finally {
      await file.close();
    }
  } catch (err) {
    const code = (err as { code?: unknown }).code;
    if (code === "ENOENT") return null;
    throw new ReleaseVersionError(`the file cannot be read (${String(code ?? "error")})`);
  }
  if (bytes.length > MAX_BYTES) {
    throw new ReleaseVersionError(`the file is over ${MAX_BYTES} bytes`);
  }
  const text = bytes.toString("latin1");
  const version = text.endsWith("\n") ? text.slice(0, -1) : text;
  if (!VERSION.test(version)) {
    throw new ReleaseVersionError("the file does not hold 1 to 64 characters of [0-9A-Za-z.+-]");
  }
  return version;
}
