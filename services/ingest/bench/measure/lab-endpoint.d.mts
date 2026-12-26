// The types of lab-endpoint.mjs's exports, which test/bench-measure.test.ts imports. The script
// itself is plain JavaScript, so that an endpoint runs it with Node.js alone.
export interface EndpointArgs {
  mode: "61" | "r";
  out: string;
  dry: boolean;
  agentId: string | null;
  minutes: number | null;
  logDir: string;
  tomlPath: string;
}
/** The agent's ETW sessions, by name. */
export const SESSIONS: readonly string[];
/** The command line, without node and the script; throws an Error naming what is wrong. */
export function parseArgs(argv: string[]): EndpointArgs;
/** The agent's log files among `names`, oldest first, the active file last. */
export function logFiles(names: string[]): string[];
/** The lines of the files' texts whose `timestamp` falls in [fromMs, toMs], in order. */
export function selectLogLines(texts: string[], fromMs: number, toMs: number): string[];
/**
 * The agent's id in its log's texts, the last given by `enrollment response received` or
 * `agent identity ready`; null when neither is there.
 */
export function agentIdFrom(texts: string[]): string | null;
/** The ports of agent.toml's `url` and `heartbeat_url` lines, sorted and distinct. */
export function serverPortsFromToml(text: string): number[];
/**
 * Why the measurement cannot run, or null, from the platform and the probes, each called only
 * when the ones before it passed.
 */
export function refusalOf(
  platform: string,
  probes: {
    elevated: () => boolean;
    /** sc.exe query's text, or null when the service is not installed. */
    scQuery: () => string | null;
    /** Whether every session of SESSIONS is open. */
    sessionOpen: () => boolean;
  },
): string | null;
