import { Document, Page, StyleSheet, Text, View, renderToBuffer } from "@react-pdf/renderer";
import { type ReactElement, createElement as h } from "react";
import { eventTimelineOf, readIncidentForReport } from "../read/queries.js";
import type { IncidentDetail, ResolvedAlert, TimelineEvent } from "../read/types.js";
import type { Services } from "../services.js";
import { type ForensicExport, sealTimeline } from "./export.js";

// SPEC-013 — the forensic report render (escalón 4). GATE 1: the render module only; the HTTP
// route GET /v1/incidents/:id/report is gate 2. The PDF is BUILT programmatically via
// @react-pdf/renderer using React.createElement (NO JSX — tsconfig is untouched), NOT converted
// from HTML. React is confined to THIS module and consumed only through renderToBuffer. The
// report COMPOSES one read of the incident (its detail and the events its alerts name) and
// the SPEC-012 seal of those events, computed by the export's own sealing step — it never
// re-derives the chain or re-signs outside it (SPEC-013 Amendment 2026-10-16). The
// forensic PRIVATE key is never referenced (the export carries only pubkey + signature).

/**
 * SPEC-013 §Data contracts §5 — the canonical integrity-not-authenticity limitation note,
 * rendered VISIBLY in the PDF (report_ac_005). It states what the seal proves (integrity under
 * the shown key) AND what it does not (authenticity — that needs out-of-band confirmation of the
 * pubkey): SPEC-023 §Data contracts §5 has it say that the key is checked against the
 * fingerprint recorded at installation (ADR-0016 Amendment 2026-10-19). Exported so tests
 * assert its substance.
 */
export const INTEGRITY_LIMITATION_NOTE =
  "Integrity, not authenticity — this signature proves the evidence in this report is " +
  "intact under the key whose public half (forensic_pubkey) is shown above; it does not " +
  "prove that key is authentic. A verifier checks the key against the fingerprint recorded " +
  "at installation, outside CyberGuard (out-of-band anchoring, a record trusted " +
  "independently of this server): the SHA-256 the verifier computes over forensic_pubkey " +
  "must equal it. forensic_pubkey_sha256 above is that SHA-256 as this server computed " +
  "it, shown for convenience; it vouches for nothing.";

const styles = StyleSheet.create({
  page: {
    paddingVertical: 28,
    paddingHorizontal: 32,
    fontFamily: "Helvetica",
    fontSize: 9,
    color: "#111111",
  },
  h1: { fontSize: 16, marginBottom: 10 },
  h2: { fontSize: 12, marginTop: 10, marginBottom: 4 },
  section: { marginBottom: 8 },
  mono: { fontFamily: "Courier", fontSize: 8 },
  note: { fontSize: 8, marginTop: 6, color: "#444444" },
});

function line(key: string, text: string): ReactElement {
  return h(Text, { key }, text);
}

function section(title: string, children: ReactElement[]): ReactElement {
  return h(View, { style: styles.section }, h(Text, { style: styles.h2 }, title), ...children);
}

function mitreLines(cg: IncidentDetail["cg_mitre"]): ReactElement[] {
  if (!cg || (cg.tactics.length === 0 && cg.techniques.length === 0)) {
    return [line("mitre-none", "none mapped")];
  }
  return [
    line("mitre-ta", `Tactics: ${cg.tactics.join(", ") || "—"}`),
    line("mitre-te", `Techniques: ${cg.techniques.join(", ") || "—"}`),
  ];
}

/** An address and its port, an IPv6 address in brackets. */
function endpoint(ip: string | null, port: number | null): string {
  return `${ip?.includes(":") ? `[${ip}]` : (ip ?? "")}:${port ?? ""}`;
}

/** A logon's status: success, or failure with its code and detail (SPEC-020: `status_id` 1 or
 *  2), else its number. */
function logonStatus(e: TimelineEvent): string {
  if (e.status_id === 1) return "success";
  if (e.status_id === 2) return `failure code=${e.status_code} detail=${e.status_detail}`;
  return String(e.status_id);
}

/**
 * One event's line, by its class (SPEC-010 Amendment 2026-12-15, item 6): a process's as
 * before; a connection's direction, protocol, source and destination, pid and uid; a logon's
 * type and status, the user's domain, name and uid, the source address and host name, the
 * protocol and the elevated token.
 */
function eventLine(e: TimelineEvent, i: number): ReactElement {
  const tail = `act=${e.activity_id}  agent=${e.agent_id}`;
  if (e.class_uid === 4001) {
    return line(
      `ev-${i}`,
      `${e.event_time}  connection ${e.net_direction} ${e.net_protocol}  ${endpoint(e.src_ip, e.src_port)} -> ${endpoint(e.dst_ip, e.dst_port)}  pid=${e.process_pid} uid=${e.process_uid}  ${tail}`,
    );
  }
  if (e.class_uid === 3002) {
    const elevated = e.elevated_token === null ? "—" : String(e.elevated_token);
    return line(
      `ev-${i}`,
      `${e.event_time}  logon type=${e.logon_type_id} status=${logonStatus(e)}  user=${e.user_domain}\\${e.user_name} uid=${e.user_uid}  src=${e.src_ip} host=${e.src_hostname}  protocol=${e.auth_protocol} elevated=${elevated}  ${tail}`,
    );
  }
  if (e.class_uid !== 1007) {
    // A class no rule cites: its common members alone.
    return line(`ev-${i}`, `${e.event_time}  class=${e.class_uid}  ${tail}`);
  }
  const ppid = e.process_parent_pid === null ? "—" : String(e.process_parent_pid);
  return line(
    `ev-${i}`,
    `${e.event_time}  ${e.process_name}  pid=${e.process_pid} ppid=${ppid} ${tail}  ${e.image_file_name}`,
  );
}

function alertLine(a: ResolvedAlert, i: number): ReactElement {
  return line(
    `al-${i}`,
    `${a.title}  sev=${a.severity_id}  ${a.status}  rule=${a.rule_id ?? "—"}  score=${a.final_score}  ${a.event_time}`,
  );
}

function reportDocument(detail: IncidentDetail, exp: ForensicExport) {
  const events = exp.events;
  return h(
    Document,
    { title: `Forensic report ${detail.incident_id}` },
    h(
      Page,
      { size: "A4", style: styles.page },
      h(Text, { style: styles.h1 }, `Forensic report — ${detail.title}`),
      section("Incident", [
        line("inc-id", `Incident: ${detail.incident_id}`),
        line("inc-agent", `Agent: ${detail.agent_id}`),
        line("inc-status", `Status: ${detail.status}`),
        line("inc-sev", `Severity OCSF: ${detail.severity_id}`),
        line(
          "inc-assignee",
          `Assigned to: ${detail.assignee_email ?? detail.assigned_to ?? "unassigned"}`,
        ),
        line("inc-window", `Window start: ${detail.window_start}`),
        line("inc-times", `Created: ${detail.created_at}   Updated: ${detail.updated_at}`),
      ]),
      section("MITRE ATT&CK", mitreLines(detail.cg_mitre)),
      section(`Timeline (${events.length} event${events.length === 1 ? "" : "s"})`, [
        ...(events.length > 0 ? events.map(eventLine) : [line("ev-none", "No events.")]),
        // SPEC-010 Amendment 2026-12-15, item 3: under the timeline, outside the integrity
        // block; it says that cited events are missing, not which.
        h(
          Text,
          { key: "ev-missing", style: styles.note },
          `Cited events the store did not return: ${exp.missing_cited_events}`,
        ),
      ]),
      section(
        `Alerts (${detail.alerts.length})`,
        detail.alerts.length > 0 ? detail.alerts.map(alertLine) : [line("al-none", "No alerts.")],
      ),
      h(
        View,
        { style: styles.section },
        h(Text, { style: styles.h2 }, "Integrity"),
        h(Text, { key: "seal-cr", style: styles.mono }, `chain_root: ${exp.chain_root}`),
        h(Text, { key: "seal-rs", style: styles.mono }, `root_signature: ${exp.root_signature}`),
        h(Text, { key: "seal-pk", style: styles.mono }, `forensic_pubkey: ${exp.forensic_pubkey}`),
        h(
          Text,
          { key: "seal-fp", style: styles.mono },
          `forensic_pubkey_sha256: ${exp.forensic_pubkey_sha256}`,
        ),
        h(Text, { key: "seal-note", style: styles.note }, INTEGRITY_LIMITATION_NOTE),
      ),
    ),
  );
}

/**
 * Render an already-composed report (fetched detail + export) to a PDF Buffer. PURE: no I/O, no
 * DB — so the render itself (including the null-`cg_mitre` degradation) is unit-testable without
 * a backend (report_ac_004 part 2; the seed helper cannot persist a null `cg_mitre`).
 */
export async function renderReport(detail: IncidentDetail, exp: ForensicExport): Promise<Buffer> {
  return renderToBuffer(reportDocument(detail, exp));
}

/**
 * Compose + render a per-incident forensic PDF from one org-scoped read of the incident:
 * `IncidentDetail` (header / MITRE / alerts) and the events its alerts name, sealed by the
 * export's sealing step (`composeReport`). Returns null when the incident does not exist or
 * is cross-org (the gate-2 route maps null → 404).
 */
export async function buildReport(
  services: Pick<Services, "pg" | "ch" | "forensicKey">,
  orgId: string,
  incidentId: string,
): Promise<Buffer | null> {
  return (await composeReport(services, orgId, incidentId))?.pdf ?? null;
}

/**
 * The report and the export whose seal it transcribes: the route records what the
 * forensic key signed for it (SPEC-009's third Amendment 2026-10-15, item 3).
 */
export async function composeReport(
  services: Pick<Services, "pg" | "ch" | "forensicKey">,
  orgId: string,
  incidentId: string,
): Promise<{ pdf: Buffer; seal: ForensicExport } | null> {
  // SPEC-013 Amendment 2026-10-16: one read of the incident and its alerts; the alert
  // table and the sealed timeline both come from it.
  const read = await readIncidentForReport(services.pg, orgId, incidentId);
  if (!read) {
    return null;
  }
  // An admin's or an analyst's document alone: a logon's user name and domain are sealed
  // (ADR-0016 Amendment 2026-12-15, item 5).
  const timeline = await eventTimelineOf(services.ch, orgId, incidentId, read.eventIds, true);
  const exp = await sealTimeline(services, timeline);
  return { pdf: await renderReport(read.detail, exp), seal: exp };
}
