import { buttonVariants } from "@/components/ui/button";
import { listPath } from "@/lib/api/incidents";
import Link from "next/link";

/** A list's pages by the api's cursor: the first page of the same filters when the page read
 *  is not the first, and the next page when the api answered a cursor. The filters stay in
 *  both. */
export function Pager({
  base,
  filters,
  cursor,
  nextCursor,
}: {
  base: string;
  filters: Record<string, string | undefined>;
  cursor: string | undefined;
  nextCursor: string | null;
}) {
  if (cursor === undefined && nextCursor === null) return null;
  return (
    <nav aria-label="Pages" className="flex items-center justify-end gap-2">
      {cursor !== undefined && (
        <Link
          href={listPath(base, filters)}
          className={buttonVariants({ variant: "secondary", size: "sm" })}
        >
          First page
        </Link>
      )}
      {nextCursor !== null && (
        <Link
          href={listPath(base, { ...filters, cursor: nextCursor })}
          className={buttonVariants({ variant: "secondary", size: "sm" })}
        >
          Next page
        </Link>
      )}
    </nav>
  );
}
