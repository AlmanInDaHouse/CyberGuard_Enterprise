/**
 * The names the event itself gives, and whom it believes (SPEC-038 §Data contracts §3). The user, the
 * computer and the domain are the system's word, and are replaced wherever they stand. A profile's
 * folder is somebody's choice: it is learned from where a program runs and never from a command line,
 * and it counts inside paths alone, when it is one word and none of the list's. A folder with a chosen
 * name would otherwise hide a word of the line everywhere.
 */
import { straight } from "../words/near.js";
import type { AiEvent } from "./index.js";
import { BRANDS, type Brand, PRIVATE, takesAfter } from "./likeness.js";
import { LISTED, T } from "./words.js";

export interface OwnNames {
  users: ReadonlySet<string>;
  hosts: ReadonlySet<string>;
  domains: ReadonlySet<string>;
  /** Names of profiles that no word of the list is: replaced in every part of a path. */
  profiles: ReadonlySet<string>;
  /** Every profile's folder of one word that the program or its parent runs from: the act leaves it out. */
  runsFrom: ReadonlySet<string>;
  /** The brands of the list that the client's own domains take after: a look-alike would say who it is. */
  brands: readonly Brand[];
  computer: string | null;
  domain: string | null;
}

/** A column's text, or `null` when it says nothing. Anything but a text is no event of the view's. */
export function told(value: unknown): string | null {
  if (value === undefined || value === null || value === "") return null;
  if (typeof value !== "string") throw new Error("a column of the event is no text");
  return value;
}

/** What the folder of a profile can be called: anything else at its place is read as any other name. */
export const PROFILE = /^[\p{L}\p{N}][\p{L}\p{N}._~-]*(?: +[\p{L}\p{N}._~-]+)*\$?$/u;
/** What Windows writes as a domain and is none. */
const NOBODYS =
  /^(?:microsoftaccount|azuread|nt authority|nt service|workgroup|font driver host|window manager|builtin)$/;

export function ownNames(event: AiEvent): OwnNames {
  const users = new Set<string>();
  const hosts = new Set<string>();
  const domains = new Set<string>();
  const profiles = new Set<string>();
  const runsFrom = new Set<string>();
  const add = (set: Set<string>, value: string | null): void => {
    if (value !== null && !/^(?:-|<withheld>)$/.test(value)) set.add(value.toLowerCase());
  };
  /** A domain by its name in DNS, and the one it hangs from. */
  const addDomain = (value: string): void => {
    const labels = value.toLowerCase().split(".").filter(Boolean);
    const [only] = labels;
    if (only === undefined) return;
    if (labels.length === 1) {
      if (!T.tld.has(`.${only}`) && !PRIVATE.test(`.${only}`)) domains.add(only);
      return;
    }
    domains.add(labels.join("."));
    const own = /^(?:com?|org|net|gob|gov|ac|edu)$/.test(labels.at(-2) as string) ? 3 : 2;
    if (labels.length > own) domains.add(labels.slice(-own).join("."));
  };
  const user = told(event.user_name);
  const computer = told(event.computer);
  const domain = told(event.user_domain);
  add(users, user);
  if (user?.endsWith("$")) add(hosts, user.slice(0, -1));
  add(hosts, computer);
  if (computer?.includes(".")) {
    const at = computer.indexOf(".");
    add(hosts, computer.slice(0, at));
    addDomain(computer.slice(at + 1));
  }
  if (event.class_uid === 3002) add(hosts, told(event.src_hostname));
  add(domains, domain);
  if (domain?.includes(".")) addDomain(domain);
  for (const d of [...domains]) if (hosts.has(d)) domains.delete(d);
  for (const path of [told(event.image_file_name), told(event.parent_image)]) {
    const name = /\\users\\([^\\]{1,64})\\/i.exec(path ?? "")?.[1]?.toLowerCase();
    if (name === undefined || !PROFILE.test(name) || name.includes(" ")) continue;
    if (/^(?:public|default)$/.test(name)) continue;
    runsFrom.add(name);
    if (!LISTED.has(name)) profiles.add(name);
  }
  const labels = [
    ...new Set([...domains].filter((x) => !NOBODYS.test(x)).flatMap((x) => x.split("."))),
  ].map((x) => [x, straight(x)] as const);
  return {
    users,
    hosts,
    domains,
    profiles,
    runsFrom,
    brands: BRANDS.filter(({ name }) => labels.some(([x, plain]) => takesAfter(x, plain, name))),
    computer: computer?.toLowerCase() ?? null,
    domain: domain?.toLowerCase() ?? null,
  };
}
