import { AppShell, PageHeader } from "@/components/app-nav";
import { AutoRefresh } from "@/components/auto-refresh";
import { OrdersFilter } from "@/components/list-filters";
import { OrdersTable } from "@/components/orders-table";
import { Pager } from "@/components/pager";
import { LiveMark } from "@/components/ui/live-mark";
import { listPath } from "@/lib/api/incidents";
import { canOrder, getOrders, orderFilters } from "@/lib/api/response";
import { signedIn } from "@/lib/signed-in";
import { searchParam } from "@/lib/triage";
import { notFound, redirect } from "next/navigation";

export const dynamic = "force-dynamic";

type Params = Record<string, string | string[] | undefined>;

/** `/response` (SPEC-037 §Operational §10), an admin's and an analyst's: the org's orders, the
 *  newest first, by host, order and state, their pages by the api's cursor, read again every 30
 *  seconds while open. A viewer's request is not found and reads no order; the api's checks decide
 *  (its 403 is not found too). A filter the list does not know is not sent; a refusal of the api
 *  returns to the filters' first page when the page read was not the first, else to the unfiltered
 *  list. */
export default async function ResponsePage({ searchParams }: { searchParams: Promise<Params> }) {
  const raw = await searchParams;
  const given = Object.fromEntries(Object.entries(raw).map(([k, v]) => [k, searchParam(v)]));
  const filters = { ...orderFilters(given) };
  const cursor = given.cursor;
  const { user, client, cookieHeader } = await signedIn();
  if (!canOrder(user.role)) notFound();
  const result = await getOrders(client, cookieHeader, { ...filters, cursor });
  if (!result.ok) {
    if (result.reason === "unauthenticated") redirect("/login");
    if (result.reason === "bad_request") {
      // The unfiltered first page has nowhere further back to go: its refusal is an error.
      if (cursor === undefined && Object.values(filters).every((v) => v === undefined)) {
        throw new Error("read-API GET /v1/response/orders: 400");
      }
      redirect(cursor === undefined ? "/response" : listPath("/response", filters));
    }
    if (result.reason === "unavailable") {
      throw new Error("read-API GET /v1/response/orders: unavailable");
    }
    notFound();
  }

  return (
    <AppShell user={user} section="/response">
      <PageHeader kicker="Fleet" title="Response" actions={<LiveMark />}>
        What was ordered to the org's hosts, by whom and why, the newest first. An order is given
        from a host's page, from the agents' list or, to end a process, from the event of its start.
      </PageHeader>
      <OrdersFilter query={filters} />
      <OrdersTable items={result.data.items} withHost />
      <Pager
        base="/response"
        filters={filters}
        cursor={cursor}
        nextCursor={result.data.next_cursor}
      />
      <AutoRefresh />
    </AppShell>
  );
}
