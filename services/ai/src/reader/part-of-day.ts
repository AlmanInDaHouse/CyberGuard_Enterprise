import type { PartOfDay } from "../filter/index.js";

const formats = new Map<string, Intl.DateTimeFormat>();

function formatOf(timeZone: string): Intl.DateTimeFormat {
  let format = formats.get(timeZone);
  if (format === undefined) {
    format = new Intl.DateTimeFormat("en-US", {
      timeZone,
      weekday: "short",
      hour: "2-digit",
      hourCycle: "h23",
    });
    formats.set(timeZone, format);
  }
  return format;
}

/**
 * SPEC-039 §Operational §1.6, for an event's time as ClickHouse prints it (UTC), in the time zone
 * the admin gave. `null` when this Node does not know the zone.
 */
export function partOfDay(time: string, timeZone: string): PartOfDay | null {
  let format: Intl.DateTimeFormat;
  try {
    format = formatOf(timeZone);
  } catch {
    return null;
  }
  const parts = format.formatToParts(new Date(`${time.slice(0, 10)}T${time.slice(11, 19)}Z`));
  const of = (type: string) => parts.find((p) => p.type === type)?.value;
  const day = of("weekday");
  if (day === "Sat" || day === "Sun") return "weekend";
  const hour = Number(of("hour"));
  return hour >= 7 && hour < 20 ? "working-hours" : "night";
}
