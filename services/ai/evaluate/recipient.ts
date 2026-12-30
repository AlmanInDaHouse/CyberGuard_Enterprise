/**
 * Whom the tool asks, and with what key (SPEC-039 Amendment 2026-12-29, points 5 and 10). The refusals
 * are the sender's own (§Data contracts §1), Jev's among them.
 */
import { readFileSync } from "node:fs";
import { basename, dirname } from "node:path";
import { RefusedVariable, type SenderSettings, readSettings } from "../src/sender/config.js";
import { outsideRepositories } from "./places.js";
import { Refusal } from "./refusal.js";

export interface RecipientArguments {
  address: string;
  model: string;
  keyFile: string;
  /** An authority of its own, as CG_AI_TRIAGE_CA_FILE gives. */
  caFile?: string;
}

/** The longest key that the sender takes: KEY_MAX of `src/sender/config.ts`. */
export const SENDER_KEY_MAX = 512;

const ARGUMENT: Record<string, string> = {
  CG_AI_TRIAGE_URL: "--address",
  CG_AI_TRIAGE_MODEL: "--model",
  CG_AI_TRIAGE_KEY: "--key-file",
  CG_AI_TRIAGE_CA_FILE: "--ca-file",
};

function readKey(file: string): string {
  outsideRepositories(file, "the key's file");
  let text: string;
  try {
    text = readFileSync(file, "utf8");
  } catch {
    throw new Refusal("the key's file cannot be read");
  }
  // An editor may put a mark before the text and a line's end behind it.
  const key = text.trim();
  if (key.length > SENDER_KEY_MAX) {
    throw new Refusal(
      `the key is longer than the ${SENDER_KEY_MAX} characters that the sender takes (KEY_MAX in src/sender/config.ts): that bound has to change before this key can be used, by a client too`,
    );
  }
  return key;
}

/** The settings as the sender reads them, from an object of the tool's own: the key is in no variable of
 *  the environment and in no argument. */
export function readRecipient(given: RecipientArguments): SenderSettings {
  const key = readKey(given.keyFile);
  try {
    return readSettings(
      {
        CG_AI_TRIAGE_URL: given.address,
        CG_AI_TRIAGE_MODEL: given.model,
        CG_AI_TRIAGE_KEY: key,
        CG_AI_TRIAGE_CA_FILE: given.caFile === undefined ? "" : basename(given.caFile),
      },
      given.caFile === undefined ? undefined : dirname(given.caFile),
    );
  } catch (e) {
    if (e instanceof RefusedVariable) throw new Refusal(`${ARGUMENT[e.variable]}: ${e.message}`);
    throw e;
  }
}

/**
 * The only recipients of a recorded hour: OVHcloud's hosted models, by the end of their names, and
 * TensorX, by its whole name. The owner said yes to the first on 2026-12-29 and to the second on
 * 2026-12-30. Another needs their word again, and a change here. `more` is a test's: the program gives
 * none, and no argument of it names one.
 */
const RECORDED_ENDS = [".endpoints.kepler.ai.cloud.ovh.net"];
const TENSORX = "api.tensorx.ai";
const RECORDED_HOSTS = [TENSORX];

const hostOf = (address: string): string => new URL(address).hostname.replace(/\.+$/, "");

export function mayTakeRecorded(address: string, more: readonly string[] = []): boolean {
  const host = hostOf(address);
  return [...RECORDED_HOSTS, ...more].includes(host) || RECORDED_ENDS.some((e) => host.endsWith(e));
}

/** Whether what the filter has not touched may go there: TensorX's terms forbid code that does harm, and
 *  the line of an attack can be that (Amendment 2026-12-30, point 2). */
export const mayTakeUnfiltered = (address: string): boolean => hostOf(address) !== TENSORX;
