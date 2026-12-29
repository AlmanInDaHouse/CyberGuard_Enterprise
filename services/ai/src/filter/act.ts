/**
 * What makes two events the same act (SPEC-038 §Data contracts §5), from what the event says and never
 * from the filtered text: two unknown programs can have one text.
 */
import { createHash } from "node:crypto";
import type { EventClass } from "./index.js";
import type { Line, Token } from "./line.js";
import { isCased } from "./place.js";
import type { EventState } from "./state.js";

/** Goes up when what counts changes, so that no key of before stands for an act of now. */
const ACT_VERSION = 2;

/** A value of an act. A text of the event's never reads as a kind the filter gives: that one is a pair. */
export type Told = string | number | boolean | null | readonly Told[];

/** The key: the values written as JSON, which says where each begins and ends. */
export const actKey = (orgId: string, cls: EventClass, values: readonly Told[]): string =>
  createHash("sha256")
    .update(JSON.stringify([orgId, ACT_VERSION, cls, values]))
    .digest("hex");

/** A word of the list is read without its case, but for a switch: `-k` and `-K` are two. */
const isFolded = (t: Token): boolean =>
  t.folded === true || (t.k === "w" && !isCased(t.kind as string));

/**
 * A text as the agent sent it, but for what the act leaves out: the event's own names, which address
 * and which SID of a kind that is no group of Windows' own, and the profile's folder that its program runs from. `e` numbers those for
 * the act alone, since the filtered text may lose one of them.
 */
export function original(r: Line, e: EventState): string {
  const { raw, at } = r;
  let out = "";
  let p = 0;
  // A `<` somebody typed is written twice, so that nobody types what says that something is left out.
  const add = (to: number, folded: boolean, inPath: boolean): void => {
    if (to <= p) return;
    const typed = raw.slice(p, to);
    out += e
      .between(folded ? typed.toLowerCase() : typed, inPath)
      .map((x) => x.replaceAll("<", "<<"))
      .join("<own>");
    p = to;
  };
  for (const t of r.out) {
    add(at[t.a] as number, false, false);
    const { apart } = t;
    const inPath = t.path === true;
    if (apart !== undefined) {
      add(at[apart.a] as number, isFolded(t), inPath);
      const end = Math.max(p, at[apart.b] as number);
      if (apart.make === null) add(end, false, inPath);
      else {
        out += apart.make(e);
        p = end;
      }
    }
    add(at[t.b] as number, isFolded(t), inPath);
  }
  add(raw.length, false, false);
  return out;
}
