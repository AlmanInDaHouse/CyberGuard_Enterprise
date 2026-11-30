"use client";

import { Button, buttonVariants } from "@/components/ui/button";
import { postJson } from "@/lib/client-post";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { type FormEvent, useState } from "react";

/** An item of `GET /v1/users` (SPEC-026 §Data contracts §3). */
export interface UserItem {
  user_id: string;
  email: string;
  role: string;
  status: string;
  totp_enrolled: boolean;
  invitation: { purpose: string; expires_at: string; expired: boolean } | null;
}

const ROLES = ["admin", "analyst", "viewer"] as const;

/** An invitation just issued: its link is held here alone, in this view's memory, until the
 *  admin dismisses it or leaves the page (dash_ac_012). */
type Issued = { email: string; purpose: string; link: string; expiresAt: string };

type Action = "create" | "role" | "status" | "invitation" | "withdraw" | "reset";

/** What the view says for a refusal of the dashboard's handler, by its status and the api's
 *  `error` code. */
function refusal(action: Action, status: number, code: string | undefined): string {
  if (status === 400) {
    return action === "create" ? "Check the email and the role" : "The request was refused";
  }
  if (status === 403) return "The request was refused";
  if (status === 404) return "The user no longer exists";
  if (status === 409) {
    switch (code) {
      case "user_has_credentials":
        return "This user has credentials: a reset replaces them";
      case "user_disabled":
        return "The user is disabled";
      case "cannot_reset_self":
        return "An admin cannot reset their own credentials";
      case "no_open_invitation":
        return "The user has no open invitation";
      default:
        return action === "create"
          ? "A user with this email exists"
          : "The org needs another active admin first";
    }
  }
  if (status === 429) return "Too many attempts; try again later";
  return "The service is unavailable";
}

/** A user's open invitation, as the list shows it. */
function invitationText(invitation: UserItem["invitation"]): string {
  if (invitation === null) return "none";
  const expired = invitation.expired ? " (expired)" : "";
  return `${invitation.purpose}, until ${invitation.expires_at}${expired}`;
}

/**
 * `/users`'s view (SPEC-026 §Operational §9, phase 1): a new user, and for each user the role,
 * the status, a new invitation, its withdrawal and a reset, each through the dashboard's
 * handlers (dash_ac_009). The link of an invitation it issues, `<origin>/invitation#<token>`,
 * is shown here once: it is held in this view's memory alone, never in the address, the
 * browser's storage or a request's URL, and a reload does not show it (dash_ac_012).
 */
export function UsersAdmin({
  page,
  selfId,
  cursor,
}: {
  page: { items: UserItem[]; next_cursor: string | null };
  selfId: string;
  cursor: string | undefined;
}) {
  const router = useRouter();
  const [issued, setIssued] = useState<Issued | null>(null);
  const [message, setMessage] = useState<string | undefined>();
  const [pending, setPending] = useState(false);
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<string>("analyst");
  const [roles, setRoles] = useState<Record<string, string>>({});
  const [confirmReset, setConfirmReset] = useState<string | null>(null);

  /** Run a mutation; on success reload the list and, for an issue, show its link. */
  async function mutate(
    action: Action,
    path: string,
    body: unknown,
    issuedFor?: { email: string; purpose: string },
  ): Promise<boolean> {
    setPending(true);
    setMessage(undefined);
    const res = await postJson(path, body);
    setPending(false);
    if (res.status === 401) {
      router.push("/login");
      return false;
    }
    if (res.status === 200 || res.status === 201 || res.status === 204) {
      if (issuedFor) {
        const answered = res.body as
          | {
              token?: unknown;
              expires_at?: unknown;
              invitation?: { token?: unknown; expires_at?: unknown };
            }
          | undefined;
        const invitation = answered?.invitation ?? answered;
        if (typeof invitation?.token === "string" && typeof invitation.expires_at === "string") {
          setIssued({
            ...issuedFor,
            link: `${window.location.origin}/invitation#${invitation.token}`,
            expiresAt: invitation.expires_at,
          });
        }
      }
      router.refresh();
      return true;
    }
    const code = (res.body as { error?: unknown } | undefined)?.error;
    setMessage(refusal(action, res.status, typeof code === "string" ? code : undefined));
    return false;
  }

  async function onCreate(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const created = await mutate(
      "create",
      "/api/users",
      { email, role },
      { email: email.trim().toLowerCase(), purpose: "invite" },
    );
    if (created) setEmail("");
  }

  return (
    <div className="flex flex-col gap-6">
      {issued && (
        <section
          aria-label="New invitation"
          className="flex flex-col gap-3 rounded-md border border-notice/50 border-l-[3px] border-l-notice bg-notice-soft p-4"
        >
          <p className="text-[13px] leading-relaxed">
            The invitation of {issued.email} ({issued.purpose}), valid until {issued.expiresAt}. It
            is shown once: copy it now and hand it to the user outside CyberGuard. Whoever holds it
            can take the account until it is completed.
          </p>
          <label className="cg-label" htmlFor="invitation-link">
            Invitation link
            <input
              id="invitation-link"
              readOnly
              value={issued.link}
              onFocus={(e) => e.currentTarget.select()}
              className="cg-input cg-data"
            />
          </label>
          <div>
            <Button variant="secondary" size="sm" onClick={() => setIssued(null)}>
              Done
            </Button>
          </div>
        </section>
      )}

      {message && (
        <p role="alert" className="cg-refusal">
          {message}
        </p>
      )}

      <form
        aria-label="New user"
        className="cg-panel flex flex-wrap items-end gap-3 p-4"
        onSubmit={onCreate}
      >
        <span className="cg-section-title basis-full">New user</span>
        <label className="cg-label" htmlFor="new-user-email">
          Email
          <input
            id="new-user-email"
            type="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            className="cg-input w-72"
          />
        </label>
        <label className="cg-label" htmlFor="new-user-role">
          Role
          <select
            id="new-user-role"
            value={role}
            onChange={(e) => setRole(e.target.value)}
            className="cg-input min-w-[9rem]"
          >
            {ROLES.map((r) => (
              <option key={r} value={r}>
                {r}
              </option>
            ))}
          </select>
        </label>
        <Button type="submit" size="md" disabled={pending}>
          Create user
        </Button>
      </form>

      <div className="cg-panel overflow-x-auto">
        <table className="cg-table">
          <thead>
            <tr>
              <th>Email</th>
              <th>Role</th>
              <th>Status</th>
              <th>Authenticator</th>
              <th>Invitation</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {page.items.map((u) => {
              const self = u.user_id === selfId;
              const active = u.status === "active";
              const chosen = roles[u.user_id] ?? u.role;
              return (
                <tr key={u.user_id}>
                  <td translate="no" className="font-semibold">
                    {u.email}
                  </td>
                  <td>
                    <div className="flex items-center gap-2">
                      <select
                        aria-label={`Role of ${u.email}`}
                        value={chosen}
                        onChange={(e) => setRoles({ ...roles, [u.user_id]: e.target.value })}
                        className="cg-input cg-input-sm"
                      >
                        {ROLES.map((r) => (
                          <option key={r} value={r}>
                            {r}
                          </option>
                        ))}
                      </select>
                      <Button
                        variant="secondary"
                        size="sm"
                        disabled={pending || chosen === u.role}
                        onClick={() =>
                          mutate("role", `/api/users/${u.user_id}/role`, { role: chosen })
                        }
                      >
                        Change role
                      </Button>
                    </div>
                  </td>
                  <td>
                    <div className="flex items-center gap-2">
                      <span className={active ? "" : "text-ink-faint"}>{u.status}</span>
                      {!self && (
                        <Button
                          variant="secondary"
                          size="sm"
                          disabled={pending}
                          onClick={() =>
                            mutate("status", `/api/users/${u.user_id}/status`, {
                              status: active ? "disabled" : "active",
                            })
                          }
                        >
                          {active ? "Disable" : "Enable"}
                        </Button>
                      )}
                    </div>
                  </td>
                  <td className={u.totp_enrolled ? "" : "text-ink-faint"}>
                    {u.totp_enrolled ? "confirmed" : "not confirmed"}
                  </td>
                  <td className="text-ink-muted">{invitationText(u.invitation)}</td>
                  <td>
                    <div className="flex flex-wrap gap-2">
                      {!self && active && !u.totp_enrolled && (
                        <Button
                          variant="secondary"
                          size="sm"
                          disabled={pending}
                          onClick={() =>
                            mutate(
                              "invitation",
                              `/api/users/${u.user_id}/invitation`,
                              {},
                              { email: u.email, purpose: "invite" },
                            )
                          }
                        >
                          New invitation
                        </Button>
                      )}
                      {u.invitation && (
                        <Button
                          variant="secondary"
                          size="sm"
                          disabled={pending}
                          onClick={() =>
                            mutate("withdraw", `/api/users/${u.user_id}/invitation/withdraw`, {})
                          }
                        >
                          Withdraw invitation
                        </Button>
                      )}
                      {!self && active && confirmReset !== u.user_id && (
                        <Button
                          variant="secondary"
                          size="sm"
                          disabled={pending}
                          onClick={() => setConfirmReset(u.user_id)}
                        >
                          Reset
                        </Button>
                      )}
                      {!self && active && confirmReset === u.user_id && (
                        <>
                          <Button
                            disabled={pending}
                            variant="danger"
                            size="sm"
                            onClick={async () => {
                              setConfirmReset(null);
                              await mutate(
                                "reset",
                                `/api/users/${u.user_id}/reset`,
                                {},
                                { email: u.email, purpose: "reset" },
                              );
                            }}
                          >
                            Confirm reset
                          </Button>
                          <Button
                            variant="ghost"
                            size="sm"
                            disabled={pending}
                            onClick={() => setConfirmReset(null)}
                          >
                            Cancel
                          </Button>
                        </>
                      )}
                    </div>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      <nav aria-label="Pages" className="flex items-center justify-end gap-2">
        {cursor !== undefined && (
          <Link href="/users" className={buttonVariants({ variant: "secondary", size: "sm" })}>
            First page
          </Link>
        )}
        {page.next_cursor !== null && (
          <Link
            href={`/users?cursor=${encodeURIComponent(page.next_cursor)}`}
            className={buttonVariants({ variant: "secondary", size: "sm" })}
          >
            Next page
          </Link>
        )}
      </nav>
    </div>
  );
}
