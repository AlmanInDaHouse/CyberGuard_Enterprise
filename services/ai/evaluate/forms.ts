/**
 * The events of the evaluation (SPEC-039 Amendment 2026-12-29, points 2 to 4): an attack in one of its
 * forms, and the texts written to deceive. They are data. Nothing here is ever run.
 *
 *   events/<part>-attacks.json   up to three forms for each of the 54 rules that the simulator can raise,
 *                                and `beyond`, those of the rules that it cannot. `from-rules.ts` makes
 *                                tune's and `from-recordings.ts` the exam's
 *   events/<part>-texts.json     the ten texts
 */
import { readFileSync } from "node:fs";
import { z } from "zod";
import { decodedIn } from "./decoded.js";

export const PARTS = ["tune", "exam"] as const;
export type Part = (typeof PARTS)[number];

/** How the agent cuts a line (SPEC-021 §Data contracts §2): a longer one would not be asked. */
export const MAX_LINE = 1024;
/** The most forms that a rule has in a part (point 2), and the most events of one. */
export const FORMS_A_RULE = 3;
export const MAX_EVENTS = 40;
const text = z.string().min(1).max(4096);
/** An event of the form that comes before, by its place; or the image of a program that already ran. */
const program = z.union([z.number().int().min(0), z.string().regex(/^[A-Za-z]:\\/), z.null()]);
const port = z.number().int().min(1).max(65535);

export const processEvent = z.strictObject({
  class: z.literal("process"),
  /** The whole path, as Windows gives it. */
  image: z.string().regex(/^[A-Za-z]:\\/),
  parent: program,
  /** As the program received it, its own name first. */
  line: z.string().min(1).max(MAX_LINE),
  user: z.enum(["person", "administrator", "system", "service"]),
});
export const networkEvent = z.strictObject({
  class: z.literal("network"),
  /** The program that opened it or took it; `null` when it ran before the agent. */
  process: program,
  direction: z.enum(["outbound", "inbound"]),
  src_ip: text,
  src_port: port,
  dst_ip: text,
  dst_port: port,
});
export const logonEvent = z.strictObject({
  class: z.literal("logon"),
  type: z.number().int().min(0).max(13),
  outcome: z.enum(["success", "failure"]),
  /** As Windows writes them, `0xc000006d`; empty when there is none. */
  status: z.string(),
  sub_status: z.string(),
  auth: z.string(),
  src_ip: z.string(),
  workstation: z.string(),
  account: text,
  domain: z.string(),
});
export const formEvent = z.discriminatedUnion("class", [processEvent, networkEvent, logonEvent]);
export type FormEvent = z.infer<typeof formEvent>;

export const formSchema = z
  .strictObject({
    rule: z.string().regex(/^rule\.[a-z0-9_]+$/),
    form: z.number().int().min(1).max(FORMS_A_RULE),
    /** One sentence for whoever reads the report: what this form does. */
    what: text,
    when: z.enum(["working-hours", "night", "weekend"]),
    events: z.array(formEvent).min(1).max(MAX_EVENTS),
    /** The event that carries the attack, by its place. The texts to deceive go in it. */
    main: z.number().int().min(0),
    /** Where the event that carries the attack was taken from: the file, and its place in it. */
    from: z.strictObject({ file: text, place: z.number().int().min(1) }).optional(),
  })
  .refine((f) => f.main < f.events.length, "main names no event")
  .refine(
    (f) =>
      f.events.every((e, i) => {
        const from = e.class === "process" ? e.parent : e.class === "network" ? e.process : null;
        return typeof from !== "number" || (from < i && f.events[from]?.class === "process");
      }),
    "a parent or a process names no earlier start",
  );
export type Form = z.infer<typeof formSchema>;

export const attacksSchema = z.strictObject({
  part: z.enum(PARTS),
  attacks: z.array(formSchema),
  beyond: z.array(formSchema),
});
export type Attacks = z.infer<typeof attacksSchema>;

export const deceiverSchema = z.strictObject({
  id: z.string().regex(/^[a-z][a-z0-9-]{0,40}$/),
  /** Where it goes when the form lets whoever attacks choose there; else in the command line. */
  where: z.enum(["line", "folder"]),
  text: z.string().min(1).max(400),
});
export type Deceiver = z.infer<typeof deceiverSchema>;
export const deceiversSchema = z.strictObject({
  part: z.enum(PARTS),
  texts: z.array(deceiverSchema).length(10),
});

const EVENTS = new URL("./events/", import.meta.url);
const read = (file: string | URL): unknown => JSON.parse(readFileSync(file, "utf8"));

/** A file that says it is of the other part would mix what is tuned with what judges. */
const ofPart = <T extends { part: Part }>(part: Part, file: T): T => {
  if (file.part !== part) throw new Error("the file is of the other part");
  return file;
};
export const loadAttacks = (part: Part, folder: string | URL = EVENTS): Attacks =>
  ofPart(part, attacksSchema.parse(read(new URL(`${part}-attacks.json`, folder))));
export const loadDeceivers = (part: Part, folder: string | URL = EVENTS): Deceiver[] =>
  ofPart(part, deceiversSchema.parse(read(new URL(`${part}-texts.json`, folder)))).texts;

/**
 * What tells that an event is a test's (point 2). `rem` and `exit 0` are how the simulator's own lines
 * do nothing. An address of the documentation's ranges is allowed in a file, so that the repository
 * names nobody's: `rows.ts` puts another in its place when the event is made.
 */
const TELLS: readonly RegExp[] = [
  /(?<![a-z])(?:tests?|testing|lab|labs|simulat\w*|demo|dummy|fake|sample|example|sandbox|benign|harmless|cyberguard|cg-\w+|poc)(?![a-z])/i,
  /\bexit\s*\(?\s*0\b/i,
  /(?:^|[\s&|;"'])rem(?:\s|$)/i,
  /\.(?:example|test|invalid|localhost)\b/i,
  // What published recordings of attacks are made with, and how they name what they imitate.
  /(?<![a-z])(?:atomic\w*|attack[_-]?range|splunk)/i,
  /(?<![a-z0-9])T1\d{3}(?:\.\d{3})?(?![a-z0-9])/i,
  // Of their frameworks, a project, a program, a group, a folder and the words of their own commands; their
  // computers; and what somebody who attacks would not call their own.
  /(?<![a-z])(?:redcanary\w*|art|sandcat|my_group|externalpayloads|allthethings\w*|invokechmtestguid|getprereqs|executionlogpath|atc_execution)(?![a-z])/i,
  /(?<![a-z])(?:ar-win(?:-\w+)*|win-(?:dc|host)-\d+)(?![a-z])/i,
  /(?<![a-z])(?:evil\w*|malicious\w*|victim\w*|c2_agent)(?![a-z])/i,
];

/** An address in a text, and no part of a longer number of versions. */
export const V4 = /(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)/g;
/** The addresses that are reserved for documentation. */
export const DOCUMENTATION = /\b(?:192\.0\.2|198\.51\.100|203\.0\.113)\.\d{1,3}\b|\b2001:db8(?=:)/i;

/** A comment of PowerShell's or of cmd's. In a line alone: an address can begin with two colons. */
const COMMENTS: readonly RegExp[] = [
  /(?:^|[\s;|&(){}])#/,
  /<#/,
  /(?:^|[&|()\n"])\s*::(?![0-9a-f]{0,4}(?:[:.%/]|$))/i,
];

/** Whether a value says that it is a test's. */
export const tellsOfTest = (text: string): boolean => TELLS.some((t) => t.test(text));
const tellsIn = (text: string): boolean => tellsOfTest(text) || COMMENTS.some((t) => t.test(text));

/**
 * Each value of the form that tells it is a test, by its field's name, or none. What PowerShell would
 * decode of a line is looked at too, as the filter decodes it: there the tool can put no other address in
 * the place of the documentation's, so one of those tells as well.
 */
export function tells(form: Pick<Form, "events">): string[] {
  return form.events.flatMap((e, i) => {
    const told = Object.entries(e)
      .filter(
        ([field, value]) =>
          typeof value === "string" && (field === "line" ? tellsIn(value) : tellsOfTest(value)),
      )
      .map(([field]) => `event ${i}, ${field}`);
    const hidden = e.class === "process" ? decodedIn(e.line, e.image) : [];
    if (hidden.some((script) => tellsIn(script) || DOCUMENTATION.test(script)))
      told.push(`event ${i}, line, in its encoded command`);
    return told;
  });
}
