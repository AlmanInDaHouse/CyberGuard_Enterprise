import { SignOutButton } from "@/components/sign-out-button";
import { canReadAgents } from "@/lib/api/agents";
import { canReadAi } from "@/lib/api/ai";
import { canReadAudit } from "@/lib/api/audit";
import { canOrder } from "@/lib/api/response";
import type { SessionUser } from "@/lib/api/session";
import { canManageTokens } from "@/lib/api/tokens";
import { cn } from "@/lib/utils";
import Link from "next/link";
import type { ReactNode } from "react";

/** The navigation's entries for a role (SPEC-026 §Operational §1 and §9): every role reads the
 *  incidents, the alerts, the overview, the coverage and the playbooks (SPEC-033 §Operational §4,
 *  after the alerts), the events (SPEC-032 §Operational §6, directly after *Playbooks*), the
 *  rules (SPEC-031 §Operational §7, after the events) and its own account; an admin and an
 *  analyst reach the agents' page, the orders' (SPEC-037 §Operational §10) and the AI's (SPEC-039
 *  §Operational §11); only an admin
 *  reaches the tokens', the users' and the audit view's pages. The role shows or hides an entry;
 *  the api's checks decide. */
export function navEntries(role: string): { href: string; label: string }[] {
  return [
    { href: "/incidents", label: "Incidents" },
    { href: "/alerts", label: "Alerts" },
    // SPEC-033 §Operational §4: the overview, the coverage and the playbooks, every role's,
    // after the alerts and in that order.
    { href: "/overview", label: "Overview" },
    { href: "/coverage", label: "Coverage" },
    { href: "/playbooks", label: "Playbooks" },
    // SPEC-032 §Operational §6: the events, every role's, directly after *Playbooks*.
    { href: "/events", label: "Events" },
    // SPEC-031 §Operational §7: the rules and their state, every role's.
    { href: "/rules", label: "Rules" },
    ...(canReadAgents(role) ? [{ href: "/agents", label: "Agents" }] : []),
    // SPEC-037 §Operational §10: the orders, an admin's and an analyst's.
    ...(canOrder(role) ? [{ href: "/response", label: "Response" }] : []),
    // SPEC-039 §Operational §11: the AI's page, an admin's and an analyst's.
    ...(canReadAi(role) ? [{ href: "/ai", label: "AI" }] : []),
    ...(canManageTokens(role) ? [{ href: "/tokens", label: "Tokens" }] : []),
    ...(role === "admin" ? [{ href: "/users", label: "Users" }] : []),
    ...(canReadAudit(role) ? [{ href: "/audit", label: "Audit" }] : []),
    { href: "/account", label: "Account" },
  ];
}

/** The product's mark: a monogram block and the name. It is not a link, so that the
 *  navigation's links stay the role's entries. */
export function BrandMark({ large = false }: { large?: boolean }) {
  return (
    <span className="flex items-center gap-2.5">
      <span
        aria-hidden="true"
        className={cn(
          "relative grid place-items-center rounded-[3px] bg-ink text-canvas",
          large ? "size-9" : "size-7",
        )}
      >
        <span className={cn("cg-display", large ? "text-[13px]" : "text-[10.5px]")}>CG</span>
        <span className="absolute -right-[3px] -top-[3px] size-2 rounded-[1px] bg-accent ring-2 ring-surface" />
      </span>
      <span className="flex flex-col leading-none">
        <span className={cn("cg-display", large ? "text-[17px]" : "text-[13.5px]")}>
          CyberGuard
        </span>
        <span className="cg-eyebrow mt-0.5 text-[9.5px] tracking-[0.22em]">
          Security operations
        </span>
      </span>
    </span>
  );
}

/** The navigation shared by every signed-in page, with the session's user and the sign-out.
 *  `section` is the entry of the page shown, marked as the current one. The entries have a row of
 *  their own, since an admin's do not fit beside the mark and the sign-out; on a narrow window it
 *  scrolls, and the page does not. */
export function AppNav({ user, section }: { user: SessionUser; section?: string }) {
  return (
    <header className="sticky top-0 z-20 border-b border-line bg-surface/95 backdrop-blur-sm">
      <div className="mx-auto flex max-w-[88rem] flex-wrap items-center px-6 pt-2.5">
        <BrandMark />
        <div className="ml-auto flex items-center gap-4">
          <div className="hidden flex-col items-end leading-tight sm:flex">
            <span translate="no" className="text-[12.5px] font-medium">
              {user.email}
            </span>
            <span className="cg-eyebrow text-[9.5px]">{user.role}</span>
          </div>
          <SignOutButton />
        </div>
        <nav
          aria-label="Main"
          className="-mx-3 mt-1.5 flex h-9 min-w-0 basis-[calc(100%+1.5rem)] items-stretch overflow-x-auto text-[13px] [scrollbar-width:none]"
        >
          {navEntries(user.role).map((entry) => {
            const current = entry.href === section;
            return (
              <Link
                key={entry.href}
                href={entry.href}
                aria-current={current ? "page" : undefined}
                className={cn(
                  "relative flex shrink-0 items-center px-3 font-semibold tracking-[0.02em] [font-stretch:108%] transition-colors focus-visible:-outline-offset-2",
                  current ? "text-ink" : "text-ink-muted hover:text-ink",
                  "after:absolute after:inset-x-3 after:bottom-0 after:h-[2px] after:rounded-full",
                  current ? "after:bg-accent" : "after:bg-transparent hover:after:bg-line-strong",
                )}
              >
                {entry.label}
              </Link>
            );
          })}
        </nav>
      </div>
    </header>
  );
}

/** A signed-in page: the navigation, then the page's content. */
export function AppShell({
  user,
  section,
  children,
}: {
  user: SessionUser;
  section?: string;
  children: ReactNode;
}) {
  return (
    <>
      <AppNav user={user} section={section} />
      <main className="cg-rise mx-auto flex max-w-[88rem] flex-col gap-6 px-6 py-8">
        {children}
      </main>
    </>
  );
}

/** A page's head: a kicker, the title and what the page is about; `actions` on the right. */
export function PageHeader({
  kicker,
  title,
  children,
  actions,
}: {
  kicker: string;
  title: ReactNode;
  children?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-4 border-b border-line pb-5">
      <div className="flex min-w-0 flex-col gap-2">
        <span className="cg-eyebrow flex items-center gap-2">
          <span aria-hidden="true" className="h-[2px] w-4 bg-accent" />
          {kicker}
        </span>
        <h1 className="cg-display break-words text-[26px]">{title}</h1>
        {children && <div className="text-[13px] text-ink-muted">{children}</div>}
      </div>
      {actions && <div className="flex items-center gap-3">{actions}</div>}
    </div>
  );
}
