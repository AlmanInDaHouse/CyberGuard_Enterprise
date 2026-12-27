import { z } from "zod";

/**
 * A value the start-up checks refuse. Its message is the line the entry point prints; it names the
 * variable and never quotes the value, which may be a secret. As ingest's and the api's.
 */
export class ConfigError extends Error {
  constructor(
    readonly variable: string,
    readonly reason: string,
  ) {
    // One line: a reason that quotes a value could carry a line break.
    super(`invalid configuration: ${variable}: ${reason.replace(/[\r\n]+/g, " ")}`);
    this.name = "ConfigError";
  }
}

/** pino's levels. */
export const LOG_LEVELS = ["fatal", "error", "warn", "info", "debug", "trace", "silent"] as const;

/** Whatever `new URL()` parses, the value kept as written: zod's own `.url()` trims it. */
const urlString = (...schemes: string[]) =>
  z.string().refine(
    (value) => {
      try {
        return schemes.includes(new URL(value).protocol);
      } catch {
        return false;
      }
    },
    { message: `must be a URL (${schemes.join(", ")})` },
  );

/**
 * The reader's configuration (SPEC-039). The compose writes every one of these variables and the
 * operator none: the operator's own are the sender's (§Data contracts §1).
 */
const EnvSchema = z.object({
  AI_PG_URL: urlString("postgres:", "postgresql:"),
  AI_CH_URL: urlString("http:", "https:"),
  AI_CH_USER: z.string().min(1).default("cg_ai"),
  AI_CH_PASSWORD: z.string().default(""),
  // The database that holds the view of the events, the one thing cg_ai reads there.
  AI_CH_DB: z.string().min(1).default("cyberguard_ai"),
  // The sender, on `ai-link`, which has no TLS (§Data contracts §6).
  AI_SENDER_URL: urlString("http:"),
  AI_LOG_LEVEL: z.enum(LOG_LEVELS).default("info"),
});

export type ReaderConfig = z.infer<typeof EnvSchema>;

/** The reason a check gives, in words that never quote the value. */
function reasonOf(issue: z.core.$ZodIssue, env: NodeJS.ProcessEnv): string {
  if (issue.code === "invalid_type" && env[String(issue.path[0])] === undefined) return "required";
  if (issue.code === "too_small" && issue.origin === "string") return "must not be empty";
  if (issue.code === "invalid_value") {
    return `must be one of ${issue.values.map(String).join(", ")}`;
  }
  return issue.message;
}

/** The configuration `env` gives, or a ConfigError naming the first variable refused. */
export function loadReaderConfig(env: NodeJS.ProcessEnv = process.env): ReaderConfig {
  const parsed = EnvSchema.safeParse(env);
  if (!parsed.success) {
    const issue = parsed.error.issues[0] as z.core.$ZodIssue;
    throw new ConfigError(issue.path.join("."), reasonOf(issue, env));
  }
  return parsed.data;
}
