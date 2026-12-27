import { X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

/**
 * The operator's variables of the triage (SPEC-039 §Data contracts §1), read under the names that the
 * operator writes, so that a refusal names what is in `.env`. The investigator's three are read by
 * nothing yet.
 */

/** Where the bundle mounts `ai-ca/`, read-only. */
export const CA_DIR = "/run/cyberguard/ai-ca";

const URL_MAX = 2048;
const MODEL_MAX = 100;
const KEY_MAX = 512;

/** Jev is refused until ADR-0024 is amended (its §8): by its vendor's host and by its name. */
const REFUSED_HOST = "typesafe.ai";
const REFUSED_MODEL = /^jev/i;

const PRINTABLE = /^[\x21-\x7e]+$/;
const PEM_CERTIFICATE = /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g;

type Variable =
  | "CG_AI_TRIAGE_URL"
  | "CG_AI_TRIAGE_MODEL"
  | "CG_AI_TRIAGE_KEY"
  | "CG_AI_TRIAGE_CA_FILE";

/** A variable that is refused. Its message is one line that never quotes the value. */
export class RefusedVariable extends Error {
  constructor(
    readonly variable: Variable,
    reason: string,
  ) {
    super(`${variable} ${reason}`);
    this.name = "RefusedVariable";
  }
}

export interface SenderSettings {
  /**
   * The address as it is used, shown to the admin and compared with each text's: the host in small
   * letters and without a final dot, the usual port left out. One recipient has one spelling.
   */
  address: string;
  model: string;
  key: string;
  /** The certificates of the CA file, PEM, which are then the only ones trusted; or none. */
  ca: string[] | null;
}

export function readSettings(env: NodeJS.ProcessEnv, caDir: string = CA_DIR): SenderSettings {
  const key = env.CG_AI_TRIAGE_KEY ?? "";
  if (key === "") throw new RefusedVariable("CG_AI_TRIAGE_KEY", "is empty: there is no AI triage");
  if (!PRINTABLE.test(key) || key.length > KEY_MAX) {
    throw new RefusedVariable(
      "CG_AI_TRIAGE_KEY",
      `must be 1 to ${KEY_MAX} printable ASCII characters with no blank`,
    );
  }
  return {
    address: readAddress(env.CG_AI_TRIAGE_URL ?? ""),
    model: readModel(env.CG_AI_TRIAGE_MODEL ?? ""),
    key,
    ca: readCa(env.CG_AI_TRIAGE_CA_FILE ?? "", caDir),
  };
}

function readAddress(value: string): string {
  const refuse = (reason: string) => new RefusedVariable("CG_AI_TRIAGE_URL", reason);
  if (value === "") throw refuse("is empty, and there is a key");
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw refuse("must be a full https address");
  }
  if (url.protocol !== "https:") throw refuse("must be a full https address");
  if (url.port === "0") throw refuse("must name a port that a server can have");
  // The parser drops a user part that is empty, so the written value is looked at too.
  if (url.username !== "" || url.password !== "" || /^[^:]*:[/\\]*[^/\\?#]*@/.test(value)) {
    throw refuse("must hold no user and no password");
  }
  // What is checked is the host that the connection would use: the parser has put it in small
  // letters and undone percent signs and wide characters. A final dot names the same host.
  const host = url.hostname.replace(/\.+$/, "");
  if (host === REFUSED_HOST || host.endsWith(`.${REFUSED_HOST}`)) {
    throw refuse("names a vendor that this version refuses (ADR-0024, section 8)");
  }
  url.hostname = host;
  // Written, an empty query or fragment keeps its sign, and a path has neither sign.
  if (url.href.includes("?")) throw refuse("must hold no query");
  if (url.href.includes("#")) throw refuse("must hold no fragment");
  if (value.length > URL_MAX || url.href.length > URL_MAX) {
    throw refuse(`must be at most ${URL_MAX} characters`);
  }
  return url.href;
}

function readModel(value: string): string {
  const refuse = (reason: string) => new RefusedVariable("CG_AI_TRIAGE_MODEL", reason);
  if (value === "") throw refuse("is empty, and there is a key");
  if (!PRINTABLE.test(value) || value.length > MODEL_MAX) {
    throw refuse(`must be 1 to ${MODEL_MAX} printable ASCII characters with no blank`);
  }
  if (REFUSED_MODEL.test(value)) {
    throw refuse("names a model that this version refuses (ADR-0024, section 8)");
  }
  return value;
}

/** Every certificate of the file must be one: a broken one could be the one that matters. */
function readCa(name: string, dir: string): string[] | null {
  if (name === "") return null;
  const refuse = (reason: string) => new RefusedVariable("CG_AI_TRIAGE_CA_FILE", reason);
  if (/[/\\]/.test(name)) throw refuse("must be a file's name, with no path");
  let text: string;
  try {
    text = readFileSync(join(dir, name), "utf8");
  } catch {
    throw refuse("names a file that is not in ai-ca/ or cannot be read");
  }
  const certificates = text.match(PEM_CERTIFICATE) ?? [];
  if (certificates.length === 0) throw refuse("names a file that holds no PEM certificate");
  // What is left has a mark of the format: a certificate that was cut, or a block of another kind.
  if (text.replace(PEM_CERTIFICATE, "").includes("-----")) {
    throw refuse("names a file with a certificate that cannot be read");
  }
  try {
    for (const certificate of certificates) new X509Certificate(certificate);
  } catch {
    throw refuse("names a file with a certificate that cannot be read");
  }
  return certificates;
}
