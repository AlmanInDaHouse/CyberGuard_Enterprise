// SPEC-026 §Operational §6, as the pages offer it: the statuses and the transitions a control
// shows. The api's checks decide; a control that offers a change the api refuses is answered
// `409 transition_refused`, which the page says and reloads on.

export const INCIDENT_STATUSES = [
  "open",
  "acknowledged",
  "investigating",
  "contained",
  "resolved",
  "false_positive",
] as const;

export const ALERT_STATUSES = ["new", "acknowledged", "resolved", "false_positive"] as const;

const CLOSED: readonly string[] = ["resolved", "false_positive"];

/** The statuses an incident in `status` can change to: from an open status any other of the
 *  six, from a closed one `open` alone, a reopening. */
export function incidentTargets(status: string): string[] {
  if (CLOSED.includes(status)) return ["open"];
  if (!(INCIDENT_STATUSES as readonly string[]).includes(status)) return [];
  return INCIDENT_STATUSES.filter((s) => s !== status);
}

/** The statuses an alert in `status` can change to: from `new` to `acknowledged`, `resolved` or
 *  `false_positive`; from `acknowledged` to `resolved` or `false_positive`; from a closed one,
 *  none. */
export function alertTargets(status: string): string[] {
  if (status === "new") return ["acknowledged", "resolved", "false_positive"];
  if (status === "acknowledged") return ["resolved", "false_positive"];
  return [];
}

/** OCSF's severity ids (0–6), the alerts' filter. */
export const SEVERITIES: readonly { id: string; name: string }[] = [
  { id: "0", name: "Unknown" },
  { id: "1", name: "Informational" },
  { id: "2", name: "Low" },
  { id: "3", name: "Medium" },
  { id: "4", name: "High" },
  { id: "5", name: "Critical" },
  { id: "6", name: "Fatal" },
];

/** A severity id's name, `Unknown` for an id outside 0–6. */
export function severityName(id: number | string): string {
  return SEVERITIES.find((s) => s.id === String(id))?.name ?? "Unknown";
}

/** A status as a page shows it: `false_positive` → `False positive`. A control's options keep
 *  the api's values. */
export function statusLabel(status: string): string {
  const words = status.replaceAll("_", " ");
  return words.charAt(0).toUpperCase() + words.slice(1);
}

export type TriageKind = "incident" | "alert";

/** What a control says for a refusal of the dashboard's handler, by its status and the api's
 *  `error` code, and whether the page reloads: every `409` reloads (§9), and so does an invalid
 *  assignee, whom the picker may still list. */
export function triageRefusal(
  kind: TriageKind,
  status: number,
  code: string | undefined,
): { message: string; reload: boolean } {
  const object = kind === "incident" ? "The incident" : "The alert";
  if (status === 409) {
    switch (code) {
      case "incident_changed":
      case "alert_changed":
        return {
          message: `${object} changed since this page read it; it has been reloaded.`,
          reload: true,
        };
      case "transition_refused":
        return {
          message: `${object}'s status changed, or does not allow this change; it has been reloaded.`,
          reload: true,
        };
      case "incident_superseded":
        return {
          message:
            "An open incident of the same key holds the alerts since this one closed, so it cannot be reopened; the page has been reloaded.",
          reload: true,
        };
      default:
        return { message: `${object} changed; it has been reloaded.`, reload: true };
    }
  }
  if (status === 400 && code === "invalid_assignee") {
    return { message: "This user cannot be assigned; the page has been reloaded.", reload: true };
  }
  if (status === 400 || status === 403) {
    return { message: "The request was refused.", reload: false };
  }
  if (status === 404) return { message: `${object} no longer exists.`, reload: false };
  return { message: "The service is unavailable.", reload: false };
}

/** Whether a role triages: an admin or an analyst (SPEC-026 §Operational §1), which shows the
 *  controls and the downloads; the api's checks decide. */
export function canTriage(role: string): boolean {
  return role === "admin" || role === "analyst";
}

/** A search parameter as a page reads it: its text when given once and not empty. */
export function searchParam(value: string | string[] | undefined): string | undefined {
  return typeof value === "string" && value !== "" ? value : undefined;
}
