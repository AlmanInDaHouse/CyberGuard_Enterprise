import { z } from "zod";
import { BadRequestError } from "../errors.js";

// SPEC-008 Amendment 2026-10-15 item 2 — the strict schemas of SPEC-008's routes. An
// extra field, a missing one or one of the wrong type is refused; lengths are
// JavaScript string lengths (UTF-16 code units) except a new password's (item 4).

const ROLES = ["admin", "analyst", "viewer"] as const;

/** A UUID in canonical text form, either case (SPEC-009 Amendment 2026-10-14 item 1). */
const CANONICAL_UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** A canonical UUID, read in lower case. */
const userId = z
  .string()
  .regex(CANONICAL_UUID)
  .transform((s) => s.toLowerCase());

export const totpCode = z.string().regex(/^[0-9]{6}$/);

/** A password at the login or a current password: whatever was set, bounded. */
const anyPassword = z.string().min(1).max(1024);

/**
 * A new password (item 4): 12 to 128 Unicode code points, with at least one letter and
 * one decimal digit (PCI DSS v4.0 8.3.6; OWASP ASVS 4.0 V2.1.1, V2.1.2).
 */
export const newPassword = z.string().refine((s) => {
  const points = Array.from(s).length;
  return points >= 12 && points <= 128 && /\p{L}/u.test(s) && /\p{Nd}/u.test(s);
});

/**
 * The login's address: 1 to 254 once trimmed, with no NUL, which Postgres cannot take
 * as text (Amendment item 2). The service trims and lower-cases it (item 3).
 */
const loginEmail = z.string().refine((s) => {
  const t = s.trim().toLowerCase();
  return t.length >= 1 && t.length <= 254 && !t.includes("\u0000");
});

export const LoginBody = z
  .object({ email: loginEmail, password: anyPassword, totp_code: totpCode })
  .strict();

export const TotpConfirmBody = z.object({ userId, totp_code: totpCode }).strict();

export const PasswordBody = z
  .object({ currentPassword: anyPassword, newPassword, totp_code: totpCode })
  .strict();

/** A new user's address: trimmed and lower-cased first, then checked (Amendment item 3). */
const newEmail = z
  .string()
  .transform((e) => e.trim().toLowerCase())
  .pipe(z.string().max(254).email());

/** `POST /v1/users` (SPEC-026 §Data contracts §3): an address and a role; the user chooses
 *  the password at the invitation's completion. With them the admin's own fresh code, as in each
 *  act that lets someone order (SPEC-037 §Operational §2). */
export const CreateUserBody = z
  .object({ email: newEmail, role: z.enum(ROLES), totp_code: totpCode })
  .strict();

/** The host's command (SPEC-008 §Operational §6) keeps a body of its own with a password
 *  (SPEC-026 Depends on, SPEC-008's amendment by scope). */
export const CliCreateUserBody = z
  .object({ email: newEmail, password: newPassword, role: z.enum(ROLES) })
  .strict();

/** An invitation as its holder sends it: any text, bounded, which the api hashes. */
const invitationToken = z.string().min(1).max(256);

export const InvitationTotpBody = z.object({ token: invitationToken }).strict();

export const InvitationCompleteBody = z
  .object({ token: invitationToken, password: newPassword, totp_code: totpCode })
  .strict();

/** The body of a mutation that takes none: `{}`. */
export const EmptyBody = z.object({}).strict();

/** The body of an act that takes the admin's code alone: an invitation's issue and a reset
 *  (SPEC-037 §Operational §2). */
export const CodeBody = z.object({ totp_code: totpCode }).strict();

/** A change of role takes a code whatever the two roles (SPEC-037 §Operational §2). */
export const RoleBody = z.object({ role: z.enum(ROLES), totp_code: totpCode }).strict();

/** Enabling a user takes a code; disabling one takes none, and a code there is an extra field
 *  (SPEC-037 §Operational §2). */
export const StatusBody = z.discriminatedUnion("status", [
  z.object({ status: z.literal("active"), totp_code: totpCode }).strict(),
  z.object({ status: z.literal("disabled") }).strict(),
]);

/** Parse a body with its schema; a body that fails is a BadRequestError (400). */
export function parseBody<S extends z.ZodTypeAny>(schema: S, body: unknown): z.infer<S> {
  const parsed = schema.safeParse(body);
  if (!parsed.success) throw new BadRequestError();
  return parsed.data;
}

/** A canonical UUID read in lower case, or null for any other `:id`. */
export function canonicalId(raw: string): string | null {
  return CANONICAL_UUID.test(raw) ? raw.toLowerCase() : null;
}
