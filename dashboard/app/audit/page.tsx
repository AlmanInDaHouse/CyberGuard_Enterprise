import { AppShell, PageHeader } from "@/components/app-nav";
import {
  AuditLogTable,
  AuditTabs,
  type AuditView,
  DetectionHistoryTable,
  TriageHistoryTable,
} from "@/components/audit-views";
import {
  AuditLogFilter,
  DetectionHistoryFilter,
  TriageHistoryFilter,
} from "@/components/list-filters";
import { Pager } from "@/components/pager";
import {
  auditLogFilters,
  canReadAudit,
  getAuditLog,
  getTriageHistory,
  triageHistoryFilters,
} from "@/lib/api/audit";
import { detectionHistoryFilters, getDetectionHistory } from "@/lib/api/detection";
import type { ReadResult } from "@/lib/api/result";
import { signedIn } from "@/lib/signed-in";
import { searchParam } from "@/lib/triage";
import { headers } from "next/headers";
import { notFound, redirect } from "next/navigation";

export const dynamic = "force-dynamic";

type Params = Record<string, string | string[] | undefined>;

/** The page's request's `X-Forwarded-For`, passed on as received; none when it carries none. */
async function forwardedFor(): Promise<Record<string, string>> {
  const xff = (await headers()).get("x-forwarded-for");
  return xff === null ? {} : { "x-forwarded-for": xff };
}

/** What the page does with a refused read: the login, its view's unfiltered first page, or not
 *  found; `unavailable` is shown. */
function refused(result: ReadResult<unknown>, base: string): void {
  if (result.ok || result.reason === "unavailable") return;
  if (result.reason === "unauthenticated") redirect("/login");
  if (result.reason === "bad_request") redirect(base);
  notFound();
}

/** `/audit` (SPEC-026 §Operational §9, phase 4), an admin's: `audit_log`, the triage history and
 *  the detection controls' history (SPEC-031 §Operational §7), each a view of its own with its
 *  filters and its pages by the api's cursor. Each read is the api's to record (`audit.read`, §Operational §8), so the page reads one view at a time, with
 *  the session cookie alone and the request's `X-Forwarded-For`. Another role's request is not
 *  found and reads nothing; the api's checks decide (its 403 is not found too). */
export default async function AuditPage({ searchParams }: { searchParams: Promise<Params> }) {
  const raw = await searchParams;
  const given = Object.fromEntries(Object.entries(raw).map(([k, v]) => [k, searchParam(v)]));
  const view: AuditView =
    given.view === "triage" ? "triage" : given.view === "detection" ? "detection" : "log";
  const cursor = given.cursor;
  const { user, client, cookieHeader } = await signedIn();
  if (!canReadAudit(user.role)) notFound();
  const forwarded = await forwardedFor();

  let body: React.ReactNode;
  if (view === "log") {
    const filters = auditLogFilters(given);
    const result = await getAuditLog(client, cookieHeader, forwarded, { ...filters, cursor });
    refused(result, "/audit");
    body = result.ok ? (
      <>
        <AuditLogFilter query={filters} />
        <AuditLogTable items={result.data.items} />
        <Pager
          base="/audit"
          filters={{ ...filters }}
          cursor={cursor}
          nextCursor={result.data.next_cursor}
        />
      </>
    ) : (
      <Unavailable />
    );
  } else if (view === "detection") {
    // SPEC-031 §Operational §7: the detection controls' history, the third view.
    const filters = detectionHistoryFilters(given);
    const result = await getDetectionHistory(client, cookieHeader, forwarded, {
      ...filters,
      cursor,
    });
    refused(result, "/audit?view=detection");
    body = result.ok ? (
      <>
        <DetectionHistoryFilter query={filters} />
        <DetectionHistoryTable items={result.data.items} />
        <Pager
          base="/audit"
          filters={{ view: "detection", ...filters }}
          cursor={cursor}
          nextCursor={result.data.next_cursor}
        />
      </>
    ) : (
      <Unavailable />
    );
  } else {
    const filters = triageHistoryFilters(given);
    const result = await getTriageHistory(client, cookieHeader, forwarded, { ...filters, cursor });
    refused(result, "/audit?view=triage");
    body = result.ok ? (
      <>
        <TriageHistoryFilter query={filters} />
        <TriageHistoryTable items={result.data.items} />
        <Pager
          base="/audit"
          filters={{ view: "triage", ...filters }}
          cursor={cursor}
          nextCursor={result.data.next_cursor}
        />
      </>
    ) : (
      <Unavailable />
    );
  }

  return (
    <AppShell user={user} section="/audit">
      <PageHeader kicker="Administration" title="Audit">
        The org's audit log, triage history and detection controls' history, the newest first. Each
        read of this page is recorded in the audit log.
      </PageHeader>
      <AuditTabs view={view} />
      {body}
    </AppShell>
  );
}

function Unavailable() {
  return (
    <p role="alert" className="cg-refusal">
      The audit view is unavailable: its read could not be recorded.
    </p>
  );
}
