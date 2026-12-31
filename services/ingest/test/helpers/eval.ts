import type {
  NormalizedLogonEvent,
  NormalizedNetworkEvent,
  NormalizedProcessEvent,
} from "../../src/detect/types.js";

// SPEC-015 eval_ac_* helpers: a normalized process-creation event and a raw
// (unparsed) rule document, both with sensible defaults a test overrides.
// SPEC-030 adds a normalized connection (class 4001) and logon (class 3002), and a
// raw rule of a given category.

export const IMAGE_PS = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
export const IMAGE_WINWORD = "C:\\Program Files\\Microsoft Office\\root\\Office16\\winword.exe";

const AGENT_ID = "01934abc-def0-7000-89ab-000000000001";

/** A normalized process-creation event: winword -> powershell by default. */
export function evt(over: Partial<NormalizedProcessEvent> = {}): NormalizedProcessEvent {
  return {
    eventId: "01934abc-def0-4000-89ab-000000000001",
    agentId: AGENT_ID,
    classUid: 1007,
    activityId: 1,
    platform: "windows",
    pid: 4099,
    uid: "uid",
    processName: "powershell.exe",
    imageFileName: IMAGE_PS,
    parentPid: 4012,
    parentImage: IMAGE_WINWORD,
    commandLine: null,
    processUserUid: null,
    cmdLineRedacted: false,
    cmdLinePossiblyTruncated: false,
    kernelRecordUnavailable: true,
    time: "2026-05-31 16:00:01.000000000",
    ...over,
  };
}

/**
 * A normalized connection of class 4001: by default an RDP connection the host
 * accepted from a public peer (the initiator) on its own port 3389 (ADR-0018 §4).
 */
export function netEvt(over: Partial<NormalizedNetworkEvent> = {}): NormalizedNetworkEvent {
  return {
    eventId: "01934abc-def0-4000-89ab-000000000002",
    agentId: AGENT_ID,
    classUid: 4001,
    activityId: 1,
    platform: "windows",
    pid: 1188,
    uid: null,
    image: null,
    processName: null,
    direction: "inbound",
    srcIp: "203.0.113.50",
    srcPort: 51515,
    dstIp: "10.0.0.5",
    dstPort: 3389,
    protocol: "tcp",
    time: "2026-05-31 16:00:02.000000000",
    ...over,
  };
}

/** A normalized logon of class 3002: by default a Remote Desktop logon (type 10) from a public address. */
export function logonEvt(over: Partial<NormalizedLogonEvent> = {}): NormalizedLogonEvent {
  return {
    eventId: "01934abc-def0-4000-89ab-000000000003",
    agentId: AGENT_ID,
    classUid: 3002,
    activityId: 1,
    platform: "windows",
    statusId: 1,
    logonTypeId: 10,
    statusCode: null,
    statusDetail: null,
    srcIp: "198.51.100.23",
    srcHostname: "WS-TEST-01",
    authProtocol: "Negotiate",
    userUid: null,
    userName: null,
    time: "2026-05-31 16:00:03.000000000",
    ...over,
  };
}

/**
 * A raw (unparsed) rule document with a valid `cg:` block. Pass the `detection`
 * object; `over` replaces top-level keys (e.g. a different `logsource`).
 */
export function rawRule(detection: unknown, over: Record<string, unknown> = {}): unknown {
  return {
    id: "rule.test",
    title: "Test rule",
    level: "high",
    logsource: { product: "windows", category: "process_creation" },
    detection,
    cg: {
      heuristic_score: 0.9,
      severity_id: 4,
      cg_detection_source: "rule",
      cg_mitre: { tactics: ["execution"], techniques: ["T1059.001"] },
    },
    ...over,
  };
}

/** A raw rule of `category` (SPEC-030 §Data contracts §3); `over` as for rawRule. */
export function rawCategoryRule(
  category: string,
  detection: unknown,
  over: Record<string, unknown> = {},
): unknown {
  return rawRule(detection, { logsource: { product: "windows", category }, ...over });
}
