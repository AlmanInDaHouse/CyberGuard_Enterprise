import { REFRESH_INTERVAL_MS } from "@/lib/refresh";

/** What a list with `AutoRefresh` says of its refresh: it reads the list again every 30 s. */
export function LiveMark() {
  return (
    <span className="inline-flex items-center gap-2 rounded-full border border-line bg-surface px-2.5 py-1 text-[11.5px] text-ink-muted">
      <span aria-hidden="true" className="relative flex size-2">
        <span className="absolute inline-flex size-full animate-ping rounded-full bg-accent/50 motion-reduce:animate-none" />
        <span className="relative inline-flex size-2 rounded-full bg-accent" />
      </span>
      Refreshes every {REFRESH_INTERVAL_MS / 1000} s
    </span>
  );
}
