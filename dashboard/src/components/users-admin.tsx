"use client";

import { AuthenticatorCode, CODES_LIMITED, CODE_REFUSED } from "@/components/authenticator-code";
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

type CodedAction = "role" | "enable" | "invitation" | "reset";
/** A row's acts that take the admin's own code (SPEC-037 §Operational §2), each confirmed in a
 *  form of its own: the form's name before the user's email, its button, the handler it posts to
 *  and the purpose of the invitation it issues. A disable and a withdrawal take no code. */
const CODED: Record<
  CodedAction,
  { title: string; confirm: string; route: string; purpose?: string }
> = {
  role: { title: "Change role of", confirm: "Confirm role", route: "role" },
  enable: { title: "Enable", confirm: "Confirm enable", route: "status" },
  invitation: {
    title: "New invitation of",
    confirm: "Confirm invitation",
    route: "invitation",
    purpose: "invite",
  },
  reset: { title: "Reset", confirm: "Confirm reset", route: "reset", purpose: "reset" },
};

type Action = "create" | "disable" | "withdraw" | CodedAction;

/** What the view says for a refusal of the dashboard's handler, by its status and the api's
 *  `error` code. */
function refusal(action: Action, status: number, code: string | undefined): string {
  if (code === "totp_rejected") return CODE_REFUSED;
  if (status === 400) {
    if (action === "create") {
      return "Check the email and the role, and give the code's six digits";
    }
    return action in CODED ? "Give the code's six digits" : "The request was refused";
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
  if (status === 429) return CODES_LIMITED;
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
 *
 * The acts that let someone order ask for the admin's code (SPEC-037 §Operational §2): a new
 * user's form has its field, and a row's act opens a form with it. A code is cleared once sent,
 * whatever the answer, since an accepted one is used up even when the act is then refused.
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
  /** The last refusal, and the act it answers, whose form shows it while it is open. */
  const [message, setMessage] = useState<{ action: Action; text: string } | undefined>();
  const [pending, setPending] = useState(false);
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<string>("analyst");
  const [newUserCode, setNewUserCode] = useState("");
  const [roles, setRoles] = useState<Record<string, string>>({});
  /** The row whose act waits for its code, at most one, and that code. */
  const [asking, setAsking] = useState<{ userId: string; action: CodedAction } | null>(null);
  const [code, setCode] = useState("");

  /** Open an act's form, or close the open one; a code typed in another is forgotten. */
  function ask(next: { userId: string; action: CodedAction } | null) {
    setAsking(next);
    setCode("");
    setMessage(undefined);
  }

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
    const error = (res.body as { error?: unknown } | undefined)?.error;
    const text = refusal(action, res.status, typeof error === "string" ? error : undefined);
    setMessage({ action, text });
    return false;
  }

  async function onCreate(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const created = await mutate(
      "create",
      "/api/users",
      { email, role, totp_code: newUserCode },
      { email: email.trim().toLowerCase(), purpose: "invite" },
    );
    setNewUserCode("");
    if (created) setEmail("");
  }

  /** Send the open form's act with its code; the form closes once the act is done. */
  async function onConfirm(u: UserItem, action: CodedAction) {
    const { route, purpose } = CODED[action];
    const fields =
      action === "role"
        ? { role: roles[u.user_id] ?? u.role }
        : action === "enable"
          ? { status: "active" }
          : {};
    const done = await mutate(
      action,
      `/api/users/${u.user_id}/${route}`,
      { ...fields, totp_code: code },
      purpose ? { email: u.email, purpose } : undefined,
    );
    setCode("");
    if (done) setAsking(null);
  }

  /** The act's form in its row, while it waits for its code. */
  function codeForm(u: UserItem, action: CodedAction) {
    if (asking?.userId !== u.user_id || asking.action !== action) return null;
    const { title, confirm } = CODED[action];
    // The role chosen while the form was open can be the one the user holds.
    const unchanged = action === "role" && (roles[u.user_id] ?? u.role) === u.role;
    return (
      <form
        aria-label={`${title} ${u.email}`}
        className="mt-2 flex min-w-[14rem] flex-col gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          onConfirm(u, action);
        }}
      >
        <AuthenticatorCode
          id={`code-${u.user_id}`}
          value={code}
          onChange={setCode}
          className="cg-input cg-input-sm"
        />
        {message?.action === action && (
          <p role="alert" className="cg-refusal">
            {message.text}
          </p>
        )}
        <div className="flex gap-2">
          <Button
            type="submit"
            variant={action === "reset" ? "danger" : "primary"}
            size="sm"
            disabled={pending || unchanged}
          >
            {confirm}
          </Button>
          <Button variant="ghost" size="sm" disabled={pending} onClick={() => ask(null)}>
            Cancel
          </Button>
        </div>
      </form>
    );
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

      {message && message.action !== asking?.action && (
        <p role="alert" className="cg-refusal">
          {message.text}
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
        <AuthenticatorCode id="new-user-totp" value={newUserCode} onChange={setNewUserCode} />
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
              const asks = asking?.userId === u.user_id ? asking.action : null;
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
                      {asks !== "role" && (
                        <Button
                          variant="secondary"
                          size="sm"
                          disabled={pending || chosen === u.role}
                          onClick={() => ask({ userId: u.user_id, action: "role" })}
                        >
                          Change role
                        </Button>
                      )}
                    </div>
                    {codeForm(u, "role")}
                  </td>
                  <td>
                    <div className="flex items-center gap-2">
                      <span className={active ? "" : "text-ink-faint"}>{u.status}</span>
                      {!self && active && (
                        <Button
                          variant="secondary"
                          size="sm"
                          disabled={pending}
                          onClick={() =>
                            mutate("disable", `/api/users/${u.user_id}/status`, {
                              status: "disabled",
                            })
                          }
                        >
                          Disable
                        </Button>
                      )}
                      {!self && !active && asks !== "enable" && (
                        <Button
                          variant="secondary"
                          size="sm"
                          disabled={pending}
                          onClick={() => ask({ userId: u.user_id, action: "enable" })}
                        >
                          Enable
                        </Button>
                      )}
                    </div>
                    {codeForm(u, "enable")}
                  </td>
                  <td className={u.totp_enrolled ? "" : "text-ink-faint"}>
                    {u.totp_enrolled ? "confirmed" : "not confirmed"}
                  </td>
                  <td className="text-ink-muted">{invitationText(u.invitation)}</td>
                  <td>
                    <div className="flex flex-wrap gap-2">
                      {!self && active && !u.totp_enrolled && asks !== "invitation" && (
                        <Button
                          variant="secondary"
                          size="sm"
                          disabled={pending}
                          onClick={() => ask({ userId: u.user_id, action: "invitation" })}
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
                      {!self && active && asks !== "reset" && (
                        <Button
                          variant="secondary"
                          size="sm"
                          disabled={pending}
                          onClick={() => ask({ userId: u.user_id, action: "reset" })}
                        >
                          Reset
                        </Button>
                      )}
                    </div>
                    {codeForm(u, "invitation")}
                    {codeForm(u, "reset")}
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
