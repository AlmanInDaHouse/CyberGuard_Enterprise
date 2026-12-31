/**
 * Whether a form of an attack raises its rule in the production engine (SPEC-039 Amendment 2026-12-29,
 * point 2): what makes an invented event one of the simulator's attacks. The engine is ingest's, read
 * from its sources as `test/stores/helpers/backends.ts` reads its migrations.
 */
import { basename } from "node:path/win32";
import { fileURLToPath } from "node:url";
import type { Form, FormEvent } from "./forms.js";

const INGEST = new URL("../../ingest/src/detect/", import.meta.url);
const RULES = fileURLToPath(new URL("../../../rules/windows/", import.meta.url));

/** The members of ingest's `NormalizedEvent` that the rules read. */
type Normalized = Record<string, unknown>;
interface Rule {
  id: string;
  correlation?: unknown;
}
export interface Engine {
  ids: ReadonlySet<string>;
  /** Whether the rule counts several events, which one form's evaluation does not follow. */
  counts(rule: string): boolean;
  /** The places of the form's events that raise its rule or, for a rule that counts, that it selects. */
  raisedBy(form: Pick<Form, "rule" | "events">): number[];
  /** The rules that one event raises, or that select it. */
  raises(events: readonly FormEvent[], i: number): string[];
  /** A command line as a rule reads it (SPEC-040 §Data contracts §1), empty when nothing is left of it. */
  folded(line: string): string;
}

export async function loadEngine(): Promise<Engine> {
  const engine = (await import(new URL("engine.ts", INGEST).href)) as {
    loadRules(dir: string): Rule[];
    evaluateRule(rule: Rule, event: Normalized): unknown;
    ruleSelects(rule: Rule, event: Normalized): boolean;
  };
  const { foldCommandLine } = (await import(new URL("command-line.ts", INGEST).href)) as {
    foldCommandLine(line: string): string | null;
  };
  const rules = new Map(engine.loadRules(RULES).map((r) => [r.id, r]));
  const of = (id: string): Rule => {
    const rule = rules.get(id);
    if (rule === undefined) throw new Error(`no such rule: ${id}`);
    return rule;
  };
  const sees = (rule: Rule, event: Normalized): boolean =>
    rule.correlation === undefined
      ? engine.evaluateRule(rule, event) !== null
      : engine.ruleSelects(rule, event);
  return {
    ids: new Set(rules.keys()),
    counts: (id) => of(id).correlation !== undefined,
    raisedBy({ rule, events }) {
      return events.flatMap((_, i) => (sees(of(rule), normalized(events, i)) ? [i] : []));
    },
    raises(events, i) {
      const event = normalized(events, i);
      return [...rules.values()].filter((rule) => sees(rule, event)).map((rule) => rule.id);
    },
    folded: (line) => foldCommandLine(line) ?? "",
  };
}

const imageOf = (events: readonly FormEvent[], from: number | string | null): string | null => {
  if (typeof from !== "number") return from;
  const e = events[from];
  return e?.class === "process" ? e.image : null;
};
const orNull = (value: string): string | null => (value === "" ? null : value);

/** One event of the form as detection has it once its parent, or its process, is found. */
function normalized(events: readonly FormEvent[], i: number): Normalized {
  const e = events[i] as FormEvent;
  const base = {
    eventId: `${i}`,
    agentId: "a",
    activityId: 1,
    platform: "windows",
    time: "2026-01-01 00:00:00.000000000",
  };
  if (e.class === "process") {
    return {
      ...base,
      classUid: 1007,
      pid: 1000 + i,
      uid: `${i}`,
      processName: basename(e.image),
      imageFileName: e.image,
      parentPid: typeof e.parent === "number" ? 1000 + e.parent : 4,
      parentImage: imageOf(events, e.parent),
      commandLine: e.line,
      processUserUid: null,
      cmdLineRedacted: false,
      cmdLinePossiblyTruncated: false,
      kernelRecordUnavailable: false,
    };
  }
  if (e.class === "network") {
    const image = imageOf(events, e.process);
    return {
      ...base,
      classUid: 4001,
      pid: typeof e.process === "number" ? 1000 + e.process : 4,
      uid: "u",
      image,
      processName: image === null ? null : basename(image),
      direction: e.direction,
      srcIp: e.src_ip,
      srcPort: e.src_port,
      dstIp: e.dst_ip,
      dstPort: e.dst_port,
      protocol: "tcp",
    };
  }
  return {
    ...base,
    classUid: 3002,
    statusId: e.outcome === "success" ? 1 : 2,
    logonTypeId: e.type,
    statusCode: orNull(e.status),
    statusDetail: orNull(e.sub_status),
    srcIp: orNull(e.src_ip),
    srcHostname: orNull(e.workstation),
    authProtocol: orNull(e.auth),
    userUid: null,
    userName: e.account,
  };
}
