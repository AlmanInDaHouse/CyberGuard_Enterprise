"use client";

import { Button } from "@/components/ui/button";
import { reasonAccepted } from "@/lib/api/agents";
import { postJson } from "@/lib/client-post";
import { useRouter } from "next/navigation";
import { useState } from "react";

// SPEC-026 §Operational §9, phase 3: an agent's revocation, an admin's (§Operational §1), with
// its reason, through the dashboard's handler (dash_ac_009). Nothing is sent before the
// confirmation; a success reloads the list by its server reads. A revocation refuses every
// endpoint that holds the agent's key, and nothing in the product undoes it
// (`docs/operations/agent-identity.md`).

/** What the control says for a refusal of the handler, and whether the list reloads. */
function refusal(status: number, code: string | undefined): { message: string; reload: boolean } {
  if (status === 409 && code === "already_revoked") {
    return { message: "The agent is already revoked; the list has been reloaded.", reload: true };
  }
  if (status === 404) return { message: "The agent no longer exists.", reload: false };
  if (status === 400) {
    return { message: "Give a reason of 1 to 500 characters.", reload: false };
  }
  if (status === 403) return { message: "The request was refused.", reload: false };
  return { message: "The service is unavailable; the agent was not revoked.", reload: false };
}

/** An agent's revocation: a button, then the reason and its confirmation. `label` names the
 *  agent, its host name or else its id. */
export function AgentRevoke({ agentId, label }: { agentId: string; label: string }) {
  const router = useRouter();
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState("");
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState<string | undefined>();

  async function confirm() {
    setPending(true);
    setMessage(undefined);
    const res = await postJson(`/api/agents/${agentId}/revoke`, { reason });
    setPending(false);
    if (res.status === 401) {
      router.push("/login");
      return;
    }
    if (res.status === 204) {
      setOpen(false);
      setReason("");
      router.refresh();
      return;
    }
    const code = (res.body as { error?: unknown } | undefined)?.error;
    const answer = refusal(res.status, typeof code === "string" ? code : undefined);
    setMessage(answer.message);
    if (answer.reload) router.refresh();
  }

  return (
    <div className="flex flex-col gap-1.5">
      {!open && (
        <Button
          variant="secondary"
          size="sm"
          onClick={() => {
            setOpen(true);
            setMessage(undefined);
          }}
        >
          Revoke
        </Button>
      )}
      {open && (
        <div className="flex min-w-[18rem] flex-col gap-2">
          <label className="cg-label" htmlFor={`revoke-${agentId}`}>
            Reason
            <textarea
              id={`revoke-${agentId}`}
              aria-label={`Reason for revoking ${label}`}
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              rows={2}
              className="cg-input min-h-[3.5rem] py-1.5"
            />
          </label>
          <p className="text-[12px] text-ink-muted">
            Every endpoint that holds this agent's key is refused, and nothing in the product undoes
            it.
          </p>
          <div className="flex gap-2">
            <Button
              variant="danger"
              size="sm"
              disabled={pending || !reasonAccepted(reason)}
              onClick={confirm}
            >
              Confirm revocation
            </Button>
            <Button
              variant="ghost"
              size="sm"
              disabled={pending}
              onClick={() => {
                setOpen(false);
                setReason("");
              }}
            >
              Cancel
            </Button>
          </div>
        </div>
      )}
      {message !== undefined && (
        <p role="alert" className="cg-refusal">
          {message}
        </p>
      )}
    </div>
  );
}
