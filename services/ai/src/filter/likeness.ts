/** What an unknown name or domain is made to look like: a word of the list, and never the name itself. */
import { WORDS } from "../words/index.js";
import { distance, nearest, straight } from "../words/near.js";
import { T } from "./words.js";

export interface Brand {
  domain: string;
  name: string;
}

/** The domains somebody would imitate: those whose own name has six letters or more, one of each name. */
export const BRANDS: readonly Brand[] = (() => {
  const brands: Brand[] = [];
  const taken = new Set<string>();
  for (const domain of Object.keys(WORDS.domain)) {
    const labels = domain.split(".");
    const name = labels.at(-2) === "gob" ? labels.at(-3) : labels.at(-2);
    if (labels.length > 3 || name === undefined || name.length < 6 || taken.has(name)) continue;
    taken.add(name);
    brands.push({ domain, name });
  }
  return brands;
})();

const stemOf = (x: string): string => x.toLowerCase().replace(/\.[a-z]+$/, "");
const nearProgram = nearest(WORDS.imitated.map((x) => [stemOf(x), x] as const));
const nearFolder = nearest(WORDS.imitatedFolders.map((x) => [x.toLowerCase(), x] as const));
const itself: ReadonlySet<string> = new Set([
  ...Object.keys(WORDS.files).map(stemOf),
  ...T.path.keys(),
]);

/** What an unknown name ends as, where it stands somewhere with an ending. */
export type Ending = "program" | "file";

/** The program a program's name resembles, or the folder that a name with no ending does. */
export function resembles(name: string, ending: Ending | undefined): string | null {
  if (itself.has(name.toLowerCase()) || ending === "file") return null;
  return ending === "program" ? nearProgram(name) : nearFolder(name);
}

/** The endings of the names that exist inside a network alone: nobody imitates a company there. */
export const PRIVATE =
  /\.(?:local|lan|corp|internal|intranet|private|home|localdomain|domain|home\.arpa)$/;

/** Whether a label is a brand's name, or is made to look like it. */
export function takesAfter(label: string, plain: string, name: string): boolean {
  const max = name.length >= 10 ? 2 : 1;
  return label === name || plain.includes(name) || distance(label, name, max) <= max;
}

/** The brand of the list a domain looks like, but for those the client's own takes after. */
export function looksLike(host: string, except: readonly Brand[]): string | null {
  if (PRIVATE.test(host)) return null;
  const labels = host.split(".");
  const brands = except.length === 0 ? BRANDS : BRANDS.filter((x) => !except.includes(x));
  if (labels.length > 1)
    for (const { domain } of brands)
      if (host.startsWith(`${domain}.`) || host.includes(`.${domain}.`)) return domain;
  for (const label of labels.slice(0, -1)) {
    const plain = straight(label);
    for (const { domain, name } of brands) if (takesAfter(label, plain, name)) return domain;
  }
  return null;
}
