import { z } from "zod";
import { parseTrustedProxies } from "./auth/source-address.js";

/**
 * A value the start-up checks refuse (SPEC-023 §Operational §2). Its message is the
 * line the entry point prints after `cg-api: fatal: `; it names the variable and does
 * not quote a value that may be a secret: a refused API_TRUSTED_PROXIES entry, an address,
 * is the one value a reason names.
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

/** pino's levels (SPEC-023 §Data contracts §3, the log levels' check). */
export const LOG_LEVELS = ["fatal", "error", "warn", "info", "debug", "trace", "silent"] as const;

/** An integer from `min` to `max`, written in decimal digits alone; `fallback` when unset. */
function integer(min: number, max: number, fallback: number) {
  return z
    .string()
    .optional()
    .transform((value, ctx) => {
      if (value === undefined) return fallback;
      const n = /^\d+$/.test(value) ? Number(value) : Number.NaN;
      if (!(n >= min && n <= max)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: `must be an integer from ${min} to ${max}`,
        });
        return z.NEVER;
      }
      return n;
    });
}

/**
 * A URL as zod 3's `.url()` read one: whatever `new URL()` parses, the value kept as written.
 * zod 4's trims it and deletes its tabs and line breaks, so it would accept values zod 3
 * refused and hand the clients another string than the one set.
 */
const urlString = () =>
  z.string().refine(
    (value) => {
      try {
        new URL(value);
        return true;
      } catch {
        return false;
      }
    },
    { message: "must be a URL" },
  );

/**
 * SPEC-008 §Configuration (auth-core), with SPEC-023 §Data contracts §3's checks.
 * Validated at startup; the service refuses to start on a missing/invalid variable
 * (mirrors services/ingest/src/config.ts). services/api is its OWN component
 * (ADR-0014 §3) with its own config surface.
 */
const Fields = z.object({
  API_PG_URL: urlString(),
  API_REDIS_URL: urlString(),
  // Read-only ClickHouse reader for the forensic event drill (ADR-0015 / SPEC-010;
  // the only ClickHouse the human API touches — reads cges_events for
  // GET /v1/incidents/:id/events). 1:1 mirror of services/ingest/src/config.ts:
  // URL required; user/password/db defaulted. The client is lazy (createClient
  // connects on first query), so the three Postgres read routes do NOT depend on
  // ClickHouse availability (ADR-0015 §Compliance).
  API_CH_URL: urlString(),
  API_CH_USER: z.string().default("default"),
  API_CH_PASSWORD: z.string().default(""),
  API_CH_DB: z.string().default("default"),
  // The passphrase the TOTP secrets are sealed under, in the api's process: the api derives
  // its key and never sends either to Postgres (SPEC-028; SPEC-008 §Data contracts §1).
  API_DB_ENC_PASSPHRASE: z.string().min(1),
  // The passphrase the DEDICATED forensic Ed25519 signing key is sealed under, in the api's
  // process (SPEC-028; SPEC-012 §Data contracts §4; ADR-0016 §5). A DISTINCT secret from
  // API_DB_ENC_PASSPHRASE: the forensic key attests evidence integrity, a different
  // purpose than the TOTP secrets' sealing, and it MUST NOT be the ingest CA. Same
  // z.string().min(1) shape — a deployment-contract value the operator sets.
  API_FORENSIC_PASSPHRASE: z.string().min(1),
  API_PORT: integer(1, 65_535, 8081),
  // Bind address for the api listener. Default loopback = the host-process
  // topology (tests, `pnpm dev`); a container needs a non-loopback bind such
  // as 0.0.0.0. Plain HTTP; TLS termination is a deployment concern.
  API_BIND_HOST: z.string().min(1).default("127.0.0.1"),
  API_RUN_MIGRATIONS: z
    .enum(["true", "false"])
    .default("false")
    .transform((v) => v === "true"),
  API_LOG_LEVEL: z.enum(LOG_LEVELS).default("info"),
  // A session's idle lifetime and its cap (SPEC-023 §Data contracts §3), bounded by
  // SPEC-008's values, which are their defaults.
  API_SESSION_IDLE_MINUTES: integer(5, 480, 480),
  API_SESSION_MAX_HOURS: integer(1, 24, 24),
  // The hops whose X-Forwarded-For the api reads (SPEC-008's second Amendment
  // 2026-10-15, the source address behind a proxy): addresses and CIDR ranges,
  // comma-separated. Unset or empty, every request's source address is its peer's.
  API_TRUSTED_PROXIES: z
    .string()
    .optional()
    .superRefine((value, ctx) => {
      try {
        parseTrustedProxies(value);
      } catch (err) {
        ctx.addIssue({ code: z.ZodIssueCode.custom, message: (err as Error).message });
      }
    }),
});

const EnvSchema = Fields.superRefine((cfg, ctx) => {
  if (cfg.API_SESSION_IDLE_MINUTES > cfg.API_SESSION_MAX_HOURS * 60) {
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      path: ["API_SESSION_IDLE_MINUTES"],
      message: "must not be above API_SESSION_MAX_HOURS",
    });
  }
});

export type Config = z.infer<typeof EnvSchema>;

/** The reason a check gives, in words that never quote the value. `env` tells an unset
 *  variable from one of the wrong type; zod's issues carry no input unless asked to. */
function reasonOf(issue: z.core.$ZodIssue, env: NodeJS.ProcessEnv): string {
  if (issue.code === "invalid_type" && env[String(issue.path[0])] === undefined) {
    return "required";
  }
  if (issue.code === "too_small" && issue.origin === "string") {
    return "must not be empty";
  }
  if (issue.code === "invalid_value") {
    return `must be one of ${issue.values.map(String).join(", ")}`;
  }
  return issue.message;
}

/** The parsed value, or a ConfigError naming the first variable refused. */
function parsedOr<T>(parsed: z.ZodSafeParseResult<T>, env: NodeJS.ProcessEnv): T {
  if (!parsed.success) {
    const issue = parsed.error.issues[0] as z.core.$ZodIssue;
    throw new ConfigError(issue.path.join("."), reasonOf(issue, env));
  }
  return parsed.data;
}

/** The configuration `env` gives, or a ConfigError naming the first variable refused. */
export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  return parsedOr(EnvSchema.safeParse(env), env);
}

type Shape = typeof Fields.shape;

/**
 * The variables a command uses, checked as the service checks them, and no other
 * (SPEC-023 §Data contracts §4: each command validates only the variables it uses).
 */
export function loadConfigFor<K extends keyof Shape>(
  keys: readonly K[],
  env: NodeJS.ProcessEnv = process.env,
): Pick<Config, K> {
  // The mask names keys of Fields alone, which zod's Exactly<> cannot see through a generic K.
  const mask = Object.fromEntries(keys.map((k) => [k, true])) as never;
  return parsedOr(Fields.pick(mask).safeParse(env), env) as unknown as Pick<Config, K>;
}
