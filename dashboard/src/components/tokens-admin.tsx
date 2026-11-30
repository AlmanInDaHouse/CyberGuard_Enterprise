"use client";

import { Timestamp } from "@/components/ui/badges";
import { Button, buttonVariants } from "@/components/ui/button";
import { SEVERAL_HOURS, SEVERAL_USES, type TokenItem } from "@/lib/api/tokens";
import { postJson } from "@/lib/client-post";
import { statusLabel } from "@/lib/triage";
import { cn } from "@/lib/utils";
import { CircleCheck, CircleDashed, CircleSlash, Clock, type LucideIcon } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { type FormEvent, useState } from "react";

/** A token just issued: held here alone, in this view's memory, until the admin dismisses it or
 *  leaves the page (dash_ac_012). */
type Issued = { token: string; maxUses: number; expiresAt: string };

type Action = "issue" | "withdraw";

const STATE_GLYPHS: Record<string, LucideIcon> = {
  active: CircleCheck,
  used_up: CircleDashed,
  expired: Clock,
  withdrawn: CircleSlash,
};

/** A token's state, with a glyph of its own so that it does not rest on colour. */
function TokenState({ state }: { state: string }) {
  const Glyph = STATE_GLYPHS[state] ?? CircleDashed;
  const live = state === "active";
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 whitespace-nowrap text-[12.5px] font-medium",
        live ? "font-semibold text-ink" : "text-ink-faint",
      )}
    >
      <Glyph aria-hidden="true" className="size-3.5" strokeWidth={2.25} />
      {statusLabel(state)}
    </span>
  );
}

/** What the view says for a refusal of the dashboard's handler. */
function refusal(action: Action, status: number, code: string | undefined): string {
  if (status === 400) {
    return action === "issue"
      ? "Give 2 to 1000 uses and 1 to 168 hours, or one use"
      : "The request was refused";
  }
  if (status === 403) return "The request was refused";
  if (status === 404) return "The token no longer exists";
  if (status === 409 && code === "already_withdrawn") return "The token is already withdrawn";
  return "The service is unavailable";
}

/** An integer of the field's text, or null. */
function integer(text: string): number | null {
  return /^[0-9]{1,4}$/.test(text) ? Number(text) : null;
}

/**
 * `/tokens`'s view (SPEC-026 §Operational §9, phase 3), an admin's: a new token for one use, for
 * 15 minutes, or for several uses and hours, the tokens with their state and uses, each one's
 * withdrawal and the agents it enrolled, through the dashboard's handlers (dash_ac_009). A token
 * it issues is shown here once, with a warning that it will not be shown again: it is held in
 * this view's memory alone, never in the address, the browser's storage or a request's URL, and
 * a reload does not show it (dash_ac_012); the api keeps its hash alone.
 */
export function TokensAdmin({
  page,
  cursor,
}: {
  page: { items: TokenItem[]; next_cursor: string | null };
  cursor: string | undefined;
}) {
  const router = useRouter();
  const [issued, setIssued] = useState<Issued | null>(null);
  const [message, setMessage] = useState<string | undefined>();
  const [pending, setPending] = useState(false);
  const [several, setSeveral] = useState(false);
  const [uses, setUses] = useState("50");
  const [hours, setHours] = useState("24");

  const usesValue = integer(uses);
  const hoursValue = integer(hours);
  const valid =
    !several ||
    (usesValue !== null &&
      usesValue >= SEVERAL_USES.min &&
      usesValue <= SEVERAL_USES.max &&
      hoursValue !== null &&
      hoursValue >= SEVERAL_HOURS.min &&
      hoursValue <= SEVERAL_HOURS.max);

  async function mutate(action: Action, path: string, body: unknown): Promise<void> {
    setPending(true);
    setMessage(undefined);
    const res = await postJson(path, body);
    setPending(false);
    if (res.status === 401) {
      router.push("/login");
      return;
    }
    if (res.status === 201 || res.status === 204) {
      if (action === "issue") {
        const answered = res.body as
          | { token?: unknown; max_uses?: unknown; expires_at?: unknown }
          | undefined;
        if (
          typeof answered?.token === "string" &&
          typeof answered.max_uses === "number" &&
          typeof answered.expires_at === "string"
        ) {
          setIssued({
            token: answered.token,
            maxUses: answered.max_uses,
            expiresAt: answered.expires_at,
          });
        } else {
          // Issued, but not shown: the token cannot be read again, so the admin is told.
          setMessage(
            "A token was issued but its answer could not be read: withdraw the newest token and issue another",
          );
        }
      }
      router.refresh();
      return;
    }
    const code = (res.body as { error?: unknown } | undefined)?.error;
    setMessage(refusal(action, res.status, typeof code === "string" ? code : undefined));
    if (res.status === 409) router.refresh();
  }

  async function onIssue(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!valid) return;
    await mutate(
      "issue",
      "/api/enrollment-tokens",
      several ? { uses: usesValue, hours: hoursValue } : { uses: 1 },
    );
  }

  return (
    <div className="flex flex-col gap-6">
      {issued && (
        <section
          aria-label="New token"
          className="flex flex-col gap-3 rounded-md border border-notice/50 border-l-[3px] border-l-notice bg-notice-soft p-4"
        >
          <p className="text-[13px] leading-relaxed">
            The token for {issued.maxUses === 1 ? "one use" : `${issued.maxUses} uses`}, valid until{" "}
            {issued.expiresAt}. It is shown once and will not be shown again: copy it now and hand
            it to whoever runs the setup, outside CyberGuard. Whoever holds it can enroll agents in
            this org until it is used up, withdrawn or expires.
          </p>
          <label className="cg-label" htmlFor="issued-token">
            Enrollment token
            <input
              id="issued-token"
              readOnly
              value={issued.token}
              onFocus={(e) => e.currentTarget.select()}
              translate="no"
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
        aria-label="Issue a token"
        className="cg-panel flex flex-wrap items-end gap-4 p-4"
        onSubmit={onIssue}
      >
        <span className="cg-section-title basis-full">New token</span>
        <fieldset className="flex flex-col gap-1.5 text-[13px]">
          <legend className="sr-only">Uses</legend>
          <label className="flex items-center gap-2">
            <input
              type="radio"
              name="token-uses"
              checked={!several}
              onChange={() => setSeveral(false)}
            />
            One use, for 15 minutes
          </label>
          <label className="flex items-center gap-2">
            <input
              type="radio"
              name="token-uses"
              checked={several}
              onChange={() => setSeveral(true)}
            />
            Several uses
          </label>
        </fieldset>
        {several && (
          <>
            <label className="cg-label" htmlFor="token-max-uses">
              Uses
              <input
                id="token-max-uses"
                inputMode="numeric"
                value={uses}
                onChange={(e) => setUses(e.target.value)}
                className="cg-input cg-data w-24"
              />
            </label>
            <label className="cg-label" htmlFor="token-hours">
              Hours
              <input
                id="token-hours"
                inputMode="numeric"
                value={hours}
                onChange={(e) => setHours(e.target.value)}
                className="cg-input cg-data w-24"
              />
            </label>
            <span className="self-center text-[12px] text-ink-muted">
              2 to 1000 uses, for 1 to 168 hours
            </span>
          </>
        )}
        <Button type="submit" size="md" disabled={pending || !valid}>
          Issue token
        </Button>
      </form>

      {page.items.length === 0 ? (
        <div className="cg-panel flex items-center justify-center px-6 py-14">
          <p data-testid="tokens-empty" className="cg-quiet">
            No tokens.
          </p>
        </div>
      ) : (
        <div className="cg-panel overflow-x-auto">
          <table data-testid="tokens-table" className="cg-table">
            <thead>
              <tr>
                <th>Token</th>
                <th>State</th>
                <th>Uses</th>
                <th>Issued</th>
                <th>Expires</th>
                <th>Withdrawn</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {page.items.map((t) => (
                <tr key={t.token_id}>
                  <td translate="no" className="cg-data text-[12px]">
                    {t.token_id}
                  </td>
                  <td>
                    <TokenState state={t.state} />
                  </td>
                  <td translate="no" className="cg-data">
                    {t.uses} / {t.max_uses}
                  </td>
                  <td className="w-[1%]">
                    <Timestamp value={t.issued_at} stacked />
                  </td>
                  <td className="w-[1%]">
                    <Timestamp value={t.expires_at} stacked />
                  </td>
                  <td className="w-[1%]">
                    {t.withdrawn_at === null ? (
                      <span className="text-ink-faint">—</span>
                    ) : (
                      <Timestamp value={t.withdrawn_at} stacked />
                    )}
                  </td>
                  <td>
                    <div className="flex flex-wrap gap-2">
                      <Link
                        href={`/agents?token_id=${t.token_id}`}
                        className={buttonVariants({ variant: "secondary", size: "sm" })}
                      >
                        Agents enrolled
                      </Link>
                      {t.withdrawn_at === null && (
                        <Button
                          variant="secondary"
                          size="sm"
                          disabled={pending}
                          onClick={() =>
                            mutate("withdraw", `/api/enrollment-tokens/${t.token_id}/withdraw`, {})
                          }
                        >
                          Withdraw
                        </Button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <nav aria-label="Pages" className="flex items-center justify-end gap-2">
        {cursor !== undefined && (
          <Link href="/tokens" className={buttonVariants({ variant: "secondary", size: "sm" })}>
            First page
          </Link>
        )}
        {page.next_cursor !== null && (
          <Link
            href={`/tokens?cursor=${encodeURIComponent(page.next_cursor)}`}
            className={buttonVariants({ variant: "secondary", size: "sm" })}
          >
            Next page
          </Link>
        )}
      </nav>
    </div>
  );
}
