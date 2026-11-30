import { severityName, statusLabel } from "@/lib/triage";
import { cn } from "@/lib/utils";
import {
  CircleCheck,
  CircleDashed,
  CircleDot,
  CircleSlash,
  Eye,
  type LucideIcon,
  ScanSearch,
  Shield,
} from "lucide-react";
import type { CSSProperties } from "react";

// The marks a dense table reads at a glance (dashboard/README.md, *Visual design*). A status is
// neutral and carries a glyph of its own, so it does not rest on colour; a severity carries its
// colour from the warm ramp and its name.

const STATUS_GLYPHS: Record<string, LucideIcon> = {
  open: CircleDot,
  new: CircleDot,
  acknowledged: Eye,
  investigating: ScanSearch,
  contained: Shield,
  resolved: CircleCheck,
  false_positive: CircleSlash,
};

const CLOSED = ["resolved", "false_positive"];

/** An incident's or an alert's status: its glyph and its name; an open one in ink, a closed one
 *  faint. */
export function StatusBadge({ status }: { status: string }) {
  const Glyph = STATUS_GLYPHS[status] ?? CircleDashed;
  const closed = CLOSED.includes(status);
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 whitespace-nowrap text-[12.5px] font-medium [font-stretch:100%]",
        closed ? "text-ink-faint" : "text-ink",
        (status === "open" || status === "new") && "font-semibold",
      )}
    >
      <Glyph
        aria-hidden="true"
        className={cn("size-3.5", closed ? "text-ink-faint" : "text-ink-muted")}
        strokeWidth={2.25}
      />
      {statusLabel(status)}
    </span>
  );
}

/** The CSS variable a row's severity rail reads (`.cg-rail`). */
export function railStyle(severityId: number): CSSProperties {
  const id = Number.isInteger(severityId) && severityId >= 0 && severityId <= 6 ? severityId : 0;
  return { "--rail": `var(--sev-${id})` } as CSSProperties;
}

const SEVERITY_TONES: Record<number, string> = {
  0: "text-sev-0 border-sev-0/40",
  1: "text-sev-1 border-sev-1/40",
  2: "text-sev-2 border-sev-2/50",
  3: "text-sev-3 border-sev-3/50 bg-sev-3/[0.07]",
  4: "text-sev-4 border-sev-4/55 bg-sev-4/[0.09]",
  5: "text-sev-5 border-sev-5/60 bg-sev-5/[0.11]",
  6: "text-raised border-sev-6 bg-sev-6 dark:text-canvas",
};

/** A severity: its id, as the api names it, and its name, in its colour; the higher, the
 *  heavier. */
export function SeverityBadge({ severityId }: { severityId: number }) {
  const tone = SEVERITY_TONES[severityId] ?? SEVERITY_TONES[0];
  return (
    <span
      className={cn(
        "inline-flex h-[1.35rem] items-center gap-1.5 whitespace-nowrap rounded-[3px] border px-1.5 text-[11px] font-bold uppercase tracking-[0.06em] [font-stretch:112%]",
        tone,
      )}
    >
      <span className="cg-data text-[10px] font-semibold opacity-80">{severityId}</span>
      {severityName(severityId)}
    </span>
  );
}

/** A score from 0 to 1: the number and a bar of its length. */
export function ScoreMeter({ score }: { score: number }) {
  const clamped = Math.max(0, Math.min(1, Number.isFinite(score) ? score : 0));
  return (
    <span className="inline-flex items-center gap-2">
      <span translate="no" className="cg-data w-9 text-right">
        {score}
      </span>
      <span aria-hidden="true" className="h-1 w-12 overflow-hidden rounded-full bg-line">
        <span
          className="block h-full rounded-full bg-ink-muted"
          style={{ width: `${clamped * 100}%` }}
        />
      </span>
    </span>
  );
}

/** A time as the api writes it, ISO 8601: its text unchanged, the date faint and the time of
 *  day in ink, so that a column of times reads by its clock. `stacked` sets the date over the
 *  time, for a table's narrow column. */
export function Timestamp({ value, stacked = false }: { value: string; stacked?: boolean }) {
  const at = value.indexOf("T");
  if (at < 0) {
    return (
      <span translate="no" className="cg-data">
        {value}
      </span>
    );
  }
  return (
    <time
      translate="no"
      dateTime={value}
      className={cn("cg-data whitespace-nowrap", stacked && "leading-tight")}
    >
      <span className={cn("text-ink-faint", stacked && "block text-[0.85em]")}>
        {value.slice(0, at)}
      </span>
      <span className={stacked ? "block" : undefined}>{value.slice(at)}</span>
    </time>
  );
}
