"use client";

import { Button } from "@/components/ui/button";
import type { AssignableUser } from "@/lib/api/types";
import { postJson } from "@/lib/client-post";
import { type TriageKind, alertTargets, incidentTargets, triageRefusal } from "@/lib/triage";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";

// SPEC-026 §Operational §9, phase 2: the triage controls of an incident's page and of the alerts'
// page, each posting to the dashboard's handler (dash_ac_009) the change and the `revision` the
// page read. A success reloads the page by its server reads; a `409` reloads it and says that the
// incident or the alert changed. They are shown to an admin and an analyst (§Operational §1);
// the api's checks decide.

/** A control's call: pending while it runs, and the message of its refusal. */
function useTriage(kind: TriageKind) {
  const router = useRouter();
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState<string | undefined>();

  async function run(path: string, body: unknown): Promise<void> {
    setPending(true);
    setMessage(undefined);
    const res = await postJson(path, body);
    setPending(false);
    if (res.status === 401) {
      router.push("/login");
      return;
    }
    if (res.status === 200) {
      router.refresh();
      return;
    }
    const code = (res.body as { error?: unknown } | undefined)?.error;
    const refusal = triageRefusal(kind, res.status, typeof code === "string" ? code : undefined);
    setMessage(refusal.message);
    if (refusal.reload) router.refresh();
  }

  return { pending, message, run };
}

function Refusal({ message }: { message: string | undefined }) {
  if (message === undefined) return null;
  return (
    <p role="alert" className="text-sm text-red-700">
      {message}
    </p>
  );
}

const select = "rounded-md border border-slate-300 px-2 py-1 text-sm";

/** An incident's status: the transitions §6 allows from its status. */
export function IncidentStatusControl({
  incidentId,
  status,
  revision,
}: {
  incidentId: string;
  status: string;
  revision: string;
}) {
  const { pending, message, run } = useTriage("incident");
  const targets = incidentTargets(status);
  const [chosen, setChosen] = useState<string>(targets[0] ?? "");
  if (targets.length === 0) return null;
  const target = targets.includes(chosen) ? chosen : (targets[0] as string);
  return (
    <div className="flex flex-col gap-1">
      <div className="flex items-center gap-2">
        <select
          aria-label="New status of the incident"
          value={target}
          onChange={(e) => setChosen(e.target.value)}
          className={select}
        >
          {targets.map((t) => (
            <option key={t} value={t}>
              {t}
            </option>
          ))}
        </select>
        <Button
          disabled={pending}
          onClick={() => run(`/api/incidents/${incidentId}/status`, { status: target, revision })}
        >
          Change status
        </Button>
      </div>
      <Refusal message={message} />
    </div>
  );
}

/** An incident's assignee: no one, or an assignable user. An assignee the list no longer holds
 *  stays the current choice, by its email when the api answered one. */
export function AssigneeControl({
  incidentId,
  assignedTo,
  assigneeEmail,
  revision,
  users,
}: {
  incidentId: string;
  assignedTo: string | null;
  assigneeEmail: string | null;
  revision: string;
  users: readonly AssignableUser[];
}) {
  const { pending, message, run } = useTriage("incident");
  const current = assignedTo ?? "";
  const [chosen, setChosen] = useState<string>(current);
  // A reload that brings another assignee or revision makes it the choice again.
  // biome-ignore lint/correctness/useExhaustiveDependencies: the revision is the reload's mark.
  useEffect(() => setChosen(current), [current, revision]);
  const listed = assignedTo === null || users.some((u) => u.user_id === assignedTo);
  return (
    <div className="flex flex-col gap-1">
      <div className="flex items-center gap-2">
        <select
          aria-label="Assignee"
          value={chosen}
          onChange={(e) => setChosen(e.target.value)}
          className={select}
        >
          <option value="">Unassigned</option>
          {!listed && assignedTo !== null && (
            <option value={assignedTo}>{`${assigneeEmail ?? assignedTo} (current)`}</option>
          )}
          {users.map((u) => (
            <option key={u.user_id} value={u.user_id}>
              {u.email}
            </option>
          ))}
        </select>
        <Button
          disabled={pending || chosen === current}
          onClick={() =>
            run(`/api/incidents/${incidentId}/assignee`, {
              user_id: chosen === "" ? null : chosen,
              revision,
            })
          }
        >
          Assign
        </Button>
      </div>
      <Refusal message={message} />
    </div>
  );
}

/** An alert's status: the transitions §6 allows from its status; none for a closed alert. */
export function AlertStatusControl({
  alertId,
  status,
  revision,
}: {
  alertId: string;
  status: string;
  revision: string;
}) {
  const { pending, message, run } = useTriage("alert");
  const targets = alertTargets(status);
  const [chosen, setChosen] = useState<string>(targets[0] ?? "");
  if (targets.length === 0) return null;
  const target = targets.includes(chosen) ? chosen : (targets[0] as string);
  return (
    <div className="flex flex-col gap-1">
      <div className="flex items-center gap-2">
        <select
          aria-label="New status of the alert"
          value={target}
          onChange={(e) => setChosen(e.target.value)}
          className={select}
        >
          {targets.map((t) => (
            <option key={t} value={t}>
              {t}
            </option>
          ))}
        </select>
        <Button
          disabled={pending}
          onClick={() => run(`/api/alerts/${alertId}/status`, { status: target, revision })}
        >
          Change alert status
        </Button>
      </div>
      <Refusal message={message} />
    </div>
  );
}
