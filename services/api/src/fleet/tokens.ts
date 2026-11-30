import { createHash, randomBytes, randomUUID } from "node:crypto";
import type { Pool } from "pg";
import { z } from "zod";
import { appendAudit } from "../auth/audit.js";
import type { RequestContext } from "../auth/service.js";
import { ConflictError, NotFoundError } from "../errors.js";
import { asStore, fromStore, inTransaction } from "../stores.js";
import {
  before,
  clampLimit,
  decodeCursor,
  encodeCursor,
  iso,
  sessionOf,
  single,
} from "./paging.js";

/**
 * SPEC-026 §Data contracts §3, *Enrollment tokens*, and §Operational §5: an admin's enrollment
 * tokens (§Operational §1).
 *
 * A token is 32 bytes of a cryptographic random source written in base64url; the database keeps
 * its SHA-256, the form SPEC-025 §Data contracts §1 fixes (the hash of its base64url characters
 * as ASCII), never its text, which the issue answers once. Its `expires_at` is the database's:
 * `now()` plus 15 minutes for one use, plus the hours asked for several; its `issued_at`, `uses`
 * and state are set by ingest's trigger (SPEC-025). An issue and a withdrawal each commit with
 * their `audit_log` row (ADR-0022 Amendment 2026-11-20): a failure of the row rolls the change
 * back and answers 503. A withdrawal is write-once in the database, which takes its own time for
 * it. The api shares no code with ingest's `issue-token`.
 */

/** `POST /v1/enrollment-tokens`: one use, or 2 to 1000 uses for 1 to 168 hours. */
export const TokenIssueBody = z.union([
  z.object({ uses: z.literal(1) }).strict(),
  z
    .object({
      uses: z.number().int().min(2).max(1000),
      hours: z.number().int().min(1).max(168),
    })
    .strict(),
]);

/** SPEC-025 §Data contracts §1: SHA-256 of the token's base64url characters as ASCII. */
export function tokenSha256(token: string): Buffer {
  return createHash("sha256").update(token, "ascii").digest();
}

export type TokenState = "active" | "used_up" | "expired" | "withdrawn";

export interface TokenItem {
  token_id: string;
  max_uses: number;
  uses: number;
  issued_at: string;
  expires_at: string;
  withdrawn_at: string | null;
  state: TokenState;
}

interface TokenRow {
  token_id: string;
  max_uses: number;
  uses: number;
  issued_at: Date;
  expires_at: Date;
  withdrawn_at: Date | null;
  state: TokenState;
  micros: string;
}

/** §Operational §5's state: withdrawn, else used up, else expired, else active. */
const TOKEN_STATE_SQL = `CASE WHEN withdrawn_at IS NOT NULL THEN 'withdrawn'
              WHEN uses >= max_uses THEN 'used_up'
              WHEN expires_at <= now() THEN 'expired'
              ELSE 'active' END`;

export function createTokensService(rawPool: Pool) {
  const pool = asStore(rawPool);

  return {
    /** `POST /v1/enrollment-tokens`: the token answered once, its row and `token.issue` in
     *  one transaction. */
    async issueToken(
      body: z.infer<typeof TokenIssueBody>,
      ctx: RequestContext,
    ): Promise<{ token_id: string; token: string; max_uses: number; expires_at: string }> {
      const session = sessionOf(ctx);
      const token = randomBytes(32).toString("base64url");
      const tokenId = randomUUID();
      const hours = "hours" in body ? body.hours : null;
      return inTransaction(pool, async (db) => {
        const r = await db.query<{ max_uses: number; expires_at: Date }>(
          `INSERT INTO ingest.enrollment_tokens
                  (token_id, token_sha256, org_id, scope, max_uses, expires_at)
           VALUES ($1, $2, $3, 'enroll', $4,
                   CASE WHEN $5::integer IS NULL THEN now() + interval '15 minutes'
                        ELSE now() + $5::integer * interval '1 hour' END)
           RETURNING max_uses, expires_at`,
          [tokenId, tokenSha256(token), session.org_id, body.uses, hours],
        );
        const row = r.rows[0];
        if (!row) throw new Error("unreachable: INSERT ... RETURNING answers its row");
        const expiresAt = row.expires_at.toISOString();
        await appendAudit(db, {
          userId: session.user_id,
          orgId: session.org_id,
          action: "token.issue",
          targetId: tokenId,
          outcome: "ok",
          sourceIp: ctx.sourceIp,
          correlationId: ctx.correlationId,
          detail: { max_uses: String(row.max_uses), expires_at: expiresAt },
        });
        return { token_id: tokenId, token, max_uses: row.max_uses, expires_at: expiresAt };
      });
    },

    /** `GET /v1/enrollment-tokens`: the org's tokens, `(issued_at, token_id)` descending;
     *  never the token or its hash, which the api's runtime role cannot read. */
    async listTokens(query: unknown, ctx: RequestContext) {
      const session = sessionOf(ctx);
      const q = (query ?? {}) as Record<string, unknown>;
      const limit = clampLimit(q.limit);
      const rawCursor = single(q.cursor);
      const cur = rawCursor === undefined ? null : decodeCursor(rawCursor);
      const args: unknown[] = [session.org_id];
      let after = "";
      if (cur) {
        args.push(cur.t, cur.id);
        after = `AND ${before("issued_at", "token_id", 2)}`;
      }
      args.push(limit + 1);
      const r = await fromStore(() =>
        rawPool.query<TokenRow>(
          `SELECT token_id, max_uses, uses, issued_at, expires_at, withdrawn_at,
                  ${TOKEN_STATE_SQL} AS state,
                  (extract(epoch FROM issued_at) * 1000000)::bigint::text AS micros
             FROM ingest.enrollment_tokens
            WHERE org_id = $1 ${after}
            ORDER BY issued_at DESC, token_id DESC
            LIMIT $${args.length}`,
          args,
        ),
      );
      const rows = r.rows.slice(0, limit);
      const last = rows.at(-1);
      return {
        items: rows.map(
          (row): TokenItem => ({
            token_id: row.token_id,
            max_uses: row.max_uses,
            uses: row.uses,
            issued_at: row.issued_at.toISOString(),
            expires_at: row.expires_at.toISOString(),
            withdrawn_at: iso(row.withdrawn_at),
            state: row.state,
          }),
        ),
        next_cursor:
          r.rows.length > limit && last ? encodeCursor(last.micros, last.token_id) : null,
      };
    },

    /** `POST /v1/enrollment-tokens/:id/withdraw`: 404 for a token of no org's or another's,
     *  409 `already_withdrawn`; the database takes its own time for the withdrawal. */
    async withdrawToken(id: string, ctx: RequestContext): Promise<void> {
      const session = sessionOf(ctx);
      await inTransaction(pool, async (db) => {
        const r = await db.query<{ withdrawn: boolean }>(
          `SELECT withdrawn_at IS NOT NULL AS withdrawn FROM ingest.enrollment_tokens
            WHERE token_id = $1 AND org_id = $2 FOR UPDATE`,
          [id, session.org_id],
        );
        const row = r.rows[0];
        if (!row) throw new NotFoundError();
        if (row.withdrawn) throw new ConflictError("token withdrawn", "already_withdrawn");
        await db.query(
          `UPDATE ingest.enrollment_tokens SET withdrawn_at = now()
            WHERE token_id = $1 AND org_id = $2`,
          [id, session.org_id],
        );
        await appendAudit(db, {
          userId: session.user_id,
          orgId: session.org_id,
          action: "token.withdraw",
          targetId: id,
          outcome: "ok",
          sourceIp: ctx.sourceIp,
          correlationId: ctx.correlationId,
        });
      });
    },
  };
}

export type TokensService = ReturnType<typeof createTokensService>;
