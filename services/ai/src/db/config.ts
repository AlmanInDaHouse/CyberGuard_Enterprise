import { z } from "zod";

/** The operator's periods, in days, as ingest bounds them (SPEC-023 §Data contracts §3;
 *  `services/ingest/src/db/clickhouse-bootstrap.ts`). */
const RETENTION_MIN_DAYS = 7;
const RETENTION_MAX_DAYS = 3650;
const RETENTION_DEFAULT_DAYS = 365;

/** A value the one-shot refuses. Its message names the variable and never quotes the value, which
 *  may hold a password. */
export class ConfigError extends Error {
  constructor(
    readonly variable: string,
    readonly reason: string,
  ) {
    super(`invalid configuration: ${variable}: ${reason}`);
    this.name = "ConfigError";
  }
}

/** Written in decimal digits alone; the default when unset. */
const retentionDays = z
  .string()
  .optional()
  .transform((value, ctx) => {
    if (value === undefined) return RETENTION_DEFAULT_DAYS;
    const n = /^\d+$/.test(value) ? Number(value) : Number.NaN;
    if (!(n >= RETENTION_MIN_DAYS && n <= RETENTION_MAX_DAYS)) {
      ctx.addIssue({
        code: "custom",
        message: `must be an integer from ${RETENTION_MIN_DAYS} to ${RETENTION_MAX_DAYS}`,
      });
      return z.NEVER;
    }
    return n;
  });

const Fields = z.object({
  AI_PG_URL: z
    .string({ error: "is required" })
    .refine((value) => URL.canParse(value), { error: "must be a URL" }),
  AI_RETENTION_PROCESS_DAYS: retentionDays,
  AI_RETENTION_NETWORK_DAYS: retentionDays,
  AI_RETENTION_LOGON_DAYS: retentionDays,
  // Whether `.env` has the triage's key, which this program is never given. The compose always says
  // it; unset, nobody has said it, and the date of a removed key stays as it is.
  AI_TRIAGE_HAS_KEY: z
    .enum(["true", ""], { error: 'must be "true" or empty' })
    .transform((value) => value === "true")
    .optional(),
});

/** What `ai-migrate` reads (SPEC-039 §Data contracts §5). */
export type MigrateConfig = z.output<typeof Fields>;

export function loadMigrateConfig(env: NodeJS.ProcessEnv = process.env): MigrateConfig {
  const parsed = Fields.safeParse(env);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    throw new ConfigError(issue?.path.join(".") ?? "", issue?.message ?? "is not valid");
  }
  return parsed.data;
}
