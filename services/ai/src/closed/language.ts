/**
 * The closed language as data (SPEC-038 §Data contracts §2 and §3): the fields of each class, the
 * placeholders and the bounds. The checker is built from it, so what it names is what may leave, and a
 * change of it is another kind of data: `data_version` goes up with it (§8, aifilter_ac_011). A word of
 * the list is not in it, but for the sets of values that §2 fixes, which the list's file holds.
 */
import { WORDS } from "../words/index.js";

export type TextClass = "process" | "network" | "logon";

/** What a direction, a protocol or a logon type outside the schema's set reads (§2). */
export const OTHER = "other";

export interface Field {
  name: string;
  /** Whether every text of the class has it. */
  always: boolean;
  longest: number;
  /**
   * What it may hold: a value as it is written; the start of a placeholder (`<sid-`); or, after a colon,
   * a kind of text that `index.ts` reads.
   */
  holds: readonly string[];
  /** Whether it holds several of its values, each once and in the alphabet's order. */
  several: boolean;
}

const bounds = {
  /** Characters of the whole text, of a line or a script, of a path or a name, and of any other field. */
  text: 8192,
  line: 4096,
  path: 2048,
  other: 256,
  /** Scripts of an event. */
  decoded: 2,
  /** The digits of a number that the list does not hold, and those of an event's together. */
  number: 3,
  digits: 6,
  /** One-letter switches of an event. */
  letters: 6,
  /** Signs side by side. */
  signs: 8,
  /** The highest number of a placeholder. */
  placeholders: 999,
} as const;

const field = (name: string, holds: readonly string[], more: Partial<Field> = {}): Field => ({
  name,
  always: false,
  longest: bounds.other,
  holds,
  several: false,
  ...more,
});
const ALWAYS = { always: true };
const PATH = { longest: bounds.path };

const head = (name: TextClass, activity: string): Field[] => [
  field("class", [name], ALWAYS),
  field("activity", [activity], ALWAYS),
  field("seen", ["never", "here", "few", "many"], ALWAYS),
  field("part_of_day", ["working-hours", "night", "weekend"], ALWAYS),
  field("computer", ["<host-"]),
];
const IMAGE = field("image", ["unknown", ":line"], { ...ALWAYS, ...PATH });
const FLAGS = field("flags", WORDS.schema.flag, { several: true });

/** In the order of §2's table. */
const fields: Readonly<Record<TextClass, readonly Field[]>> = {
  process: [
    ...head("process", "launch"),
    field("user", ["<sid-"]),
    IMAGE,
    field("name", [":line"], PATH),
    field("parent_image", ["unknown", ":line"], { ...ALWAYS, ...PATH }),
    field("command_line", [":line"], { longest: bounds.line }),
    field("decoded", [":script"], { longest: bounds.line }),
    FLAGS,
  ],
  network: [
    ...head("network", "open"),
    IMAGE,
    field("direction", [...WORDS.schema.direction, OTHER]),
    field("protocol", [...WORDS.schema.protocol, OTHER]),
    field("source", ["<address-"]),
    // The source opened the connection and never answers (ADR-0018 §4), so it has no `unlisted`.
    field("source_port", ["dynamic", ":port"]),
    field("destination", ["<address-"]),
    field("destination_port", ["dynamic", "unlisted", ":port"]),
    FLAGS,
  ],
  logon: [
    ...head("logon", "logon"),
    field("source", ["<address-"]),
    field("logon_type", [...WORDS.schema.logon_type, OTHER]),
    field("outcome", WORDS.schema.outcome),
    field("status", [":code", "<text "]),
    field("sub_status", [":code", "<text "]),
    field("auth", [":package", "<text "]),
    field("workstation", ["<host-", "<address-"]),
    field("account", ["<user-"]),
    field("account_id", ["<sid-"]),
    FLAGS,
  ],
};

const LENGTH = "length=(1-4|5-8|9-16|17-32|33-64|65-128|129+)";
const KIND = "kind=(letters|digits|mixed|base64|hex|symbols)";
/** Groups that every Windows or every domain has. */
const GROUPS = [
  "everyone|authenticated-users|anonymous|administrators|users|guests|power-users|remote-desktop-users",
  "remote-management-users|hyper-v-administrators|account-operators|server-operators|print-operators",
  "backup-operators|domain-admins|domain-users|domain-guests|domain-computers|domain-controllers",
  "schema-admins|enterprise-admins|group-policy-owners|key-admins|enterprise-key-admins|other-group",
].join("|");

/**
 * Each placeholder of §3. `-n` is its number, `(a|b)` one of some values, `:kind` among them a word of the
 * list of that kind, and what stands between brackets may be left out.
 */
const placeholders: readonly string[] = [
  "<user-n>",
  "<host-n>",
  "<drive-n>",
  "<address-n (private|public|loopback|link-local|multicast|unspecified)>",
  `<sid-n (local-system|service|built-in-account|local-user|domain-user|account|other|${GROUPS})>`,
  `<name-n ${LENGTH} ${KIND} random=(yes|no)[ like=(:imitated)]>`,
  `<domain tld=(other|:tld) ${LENGTH} digits=(yes|no)[ looks-like=(:domain)]>`,
  `<text ${LENGTH} ${KIND} entropy=(low|high)>`,
  "<path[ extension=(:extension)]>",
  "<query>",
  "<port>",
  "<userinfo>",
  "<guid>",
  "<version>",
  "<hash length=(32|40|64|96|128)>",
  "<newline>",
  "<switch>",
  "<name>",
  "<redacted>",
];

export const LANGUAGE = { fields, placeholders, bounds } as const;
