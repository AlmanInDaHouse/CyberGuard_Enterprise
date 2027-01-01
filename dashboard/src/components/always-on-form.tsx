"use client";

import { FocusedTitle } from "@/components/order-form";
import { Button } from "@/components/ui/button";
import type { AgentItem } from "@/lib/api/agents";
import { SUMMARY_NOTE } from "@/lib/api/silence";
import { postJson } from "@/lib/client-post";
import { useRouter } from "next/navigation";
import { type FormEvent, useId, useState } from "react";

// SPEC-036 Amendment 2026-12-25 §5: an admin's mark on a computer, through the dashboard's handler
// (dash_ac_009). It says what each choice does before anything is sent, and asks for no code of the
// authenticator: the mark takes away the alert of one computer's own silence and no other, and the
// form names those it leaves.

type Mark = AgentItem["always_on"];

/** What "as its kind says" means for this computer. */
function kindDecides(kind: string | null): string {
  if (kind === "server") return "It is a server, which counts as always on.";
  if (kind === "workstation") return "It is a workstation, which does not count as always on.";
  return "Its agent has not said what it is: until it does, it does not count as always on.";
}

/** The alerts that come whatever the mark says: lines 1, 7, 5 and 3 of §2. */
const LEAVES = [
  "its agent is stopped and is not back in 5 minutes;",
  "its agent comes back after 5 minutes or more and had started again while the computer had not, even if it had announced a shutdown or a sleep;",
  "it goes silent for 15 minutes without giving a reason, in the hour after an alert of a detection rule, Medium or higher and not suppressed;",
  "it goes silent for 15 minutes without giving a reason, within 2 minutes of others: 5 computers or more in all, and at least a tenth of those heard from in the last day.",
];

/** What the form says for a refusal of the handler, and whether the page reloads. */
function refusal(status: number): { message: string; reload: boolean } {
  switch (status) {
    case 409:
      return {
        message: "The agent was revoked meanwhile; the page has been reloaded.",
        reload: true,
      };
    case 404:
      return { message: "The agent no longer exists.", reload: false };
    case 400:
    case 403:
      return { message: "The request was refused.", reload: false };
    default:
      return {
        message:
          "The service did not confirm the change. The page has been reloaded: read there how the computer counts now.",
        reload: true,
      };
  }
}

export function AlwaysOnForm({ agent }: { agent: AgentItem }) {
  const router = useRouter();
  const id = useId();
  const [open, setOpen] = useState(false);
  const [chosen, setChosen] = useState<Mark>(agent.always_on);
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState<string | undefined>();

  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setPending(true);
    setMessage(undefined);
    const res = await postJson(`/api/agents/${agent.agent_id}/always-on`, { always_on: chosen });
    setPending(false);
    if (res.status === 401) {
      router.push("/login");
      return;
    }
    if (res.status === 204) {
      setOpen(false);
      router.refresh();
      return;
    }
    const answer = refusal(res.status);
    setMessage(answer.message);
    if (answer.reload) router.refresh();
  }

  if (!open) {
    return (
      <Button
        variant="secondary"
        size="sm"
        className="w-fit"
        onClick={() => {
          setChosen(agent.always_on);
          setMessage(undefined);
          setOpen(true);
        }}
      >
        Change
      </Button>
    );
  }

  const name = `Always on: ${agent.hostname ?? agent.agent_id}`;
  const choices: { mark: Mark; label: string; does: string }[] = [
    {
      mark: true,
      label: "Always on",
      does: "It should never be off: a server, or a workstation that works as one. 15 minutes of silence with no reason given raise a Medium alert.",
    },
    {
      mark: false,
      label: "Not always on",
      does: `It is turned off, moved or disconnected on purpose. Its silence alone raises no alert. ${SUMMARY_NOTE}`,
    },
    { mark: null, label: "As its kind says", does: kindDecides(agent.host_kind) },
  ];
  return (
    <form
      aria-label={name}
      onSubmit={submit}
      className="flex max-w-[44rem] flex-col gap-4 text-[13px]"
    >
      <FocusedTitle>{name}</FocusedTitle>
      <fieldset className="flex flex-col gap-3">
        <legend className="mb-2 text-ink-muted">
          Is this computer meant to be on all the time?
        </legend>
        {choices.map(({ mark, label, does }) => (
          <div key={label} className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-2">
            <input
              type="radio"
              id={`${id}-${mark}`}
              name={`${id}-mark`}
              checked={chosen === mark}
              aria-describedby={`${id}-${mark}-does`}
              onChange={() => setChosen(mark)}
              className="cg-check mt-0.5"
            />
            <label htmlFor={`${id}-${mark}`} className="font-semibold">
              {label}
            </label>
            <p id={`${id}-${mark}-does`} className="col-start-2 text-ink-muted">
              {does}
            </p>
          </div>
        ))}
      </fieldset>
      <div data-testid="mark-leaves" className="flex flex-col gap-1.5 text-ink-muted">
        <p>Whatever you choose, an alert is raised when:</p>
        <ul className="flex list-disc flex-col gap-1 pl-5">
          {LEAVES.map((when) => (
            <li key={when}>{when}</li>
          ))}
        </ul>
        <p>
          A shutdown or a sleep that the agent announced raises none by itself. The audit log keeps
          who made the change.
        </p>
      </div>
      {message !== undefined && (
        <p role="alert" className="cg-refusal">
          {message}
        </p>
      )}
      <div className="flex flex-wrap gap-2">
        <Button type="submit" size="sm" disabled={pending || chosen === agent.always_on}>
          Save
        </Button>
        <Button variant="ghost" size="sm" disabled={pending} onClick={() => setOpen(false)}>
          Cancel
        </Button>
      </div>
    </form>
  );
}
