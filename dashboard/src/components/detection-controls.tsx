"use client";

import { Button } from "@/components/ui/button";
import {
  CONDITION_LABELS,
  type ConditionKey,
  conditionsOfClass,
  reasonAccepted,
} from "@/lib/api/detection";
import { postJson } from "@/lib/client-post";
import { useRouter } from "next/navigation";
import { useState } from "react";

// SPEC-031 §Operational §7: the detection controls an admin acts with (§Operational §1), each
// posting to the dashboard's handler (suppressdash_ac_004): a rule's state, a suppression's
// expiry and revocation, and a new suppression. A success reloads the page by its server reads; a
// `409` reloads it too and says why. The role shows a control; the api's checks decide.

/** What a control says for a refusal of the handler, by its status and the api's `error` code,
 *  and whether the page reloads. */
function controlRefusal(
  status: number,
  code: string | undefined,
): { message: string; reload: boolean } {
  switch (code) {
    case "state_unchanged":
      return { message: "The rule's state changed; the page has been reloaded.", reload: true };
    case "rule_not_loaded":
      return { message: "The rule is no longer loaded; the page has been reloaded.", reload: true };
    case "suppression_inactive":
      return {
        message: "The suppression is no longer active; the page has been reloaded.",
        reload: true,
      };
    case "suppression_limit":
      return {
        message: "The org holds 500 active suppressions: revoke one before creating another.",
        reload: false,
      };
    case "expiry_out_of_range":
      return {
        message:
          "A suppression lasts at most 90 days after its creation: create another to keep it longer.",
        reload: false,
      };
    case "condition_not_applicable":
      return { message: "A condition does not apply to this rule's events.", reload: false };
    case "unknown_rule":
      return { message: "The rule is not loaded: it cannot be suppressed.", reload: false };
    case "unknown_agent":
      return { message: "The agent is not one of the org's.", reload: false };
  }
  if (status === 400) {
    return {
      message:
        "Check the values: a reason of 1 to 500 characters, 1 to 90 days, paths and user names without control characters, and addresses or networks without host bits.",
      reload: false,
    };
  }
  if (status === 403) return { message: "The request was refused.", reload: false };
  if (status === 404) return { message: "It no longer exists.", reload: false };
  return { message: "The service is unavailable; nothing was changed.", reload: false };
}

/** A control's call: pending while it runs, the message of its refusal, and `done` on success. */
function useControl() {
  const router = useRouter();
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState<string | undefined>();

  async function run(path: string, body: unknown, done?: () => void): Promise<void> {
    setPending(true);
    setMessage(undefined);
    const res = await postJson(path, body);
    setPending(false);
    if (res.status === 401) {
      router.push("/login");
      return;
    }
    if (res.status === 200 || res.status === 201 || res.status === 204) {
      done?.();
      router.refresh();
      return;
    }
    const code = (res.body as { error?: unknown } | undefined)?.error;
    const refusal = controlRefusal(res.status, typeof code === "string" ? code : undefined);
    setMessage(refusal.message);
    if (refusal.reload) router.refresh();
  }

  return { pending, message, setMessage, run };
}

function Refusal({ message }: { message: string | undefined }) {
  if (message === undefined) return null;
  return (
    <p role="alert" className="cg-refusal">
      {message}
    </p>
  );
}

/** A rule's state in the org: its disable or its enable, each with a reason. A disable states
 *  what it stops before it is confirmed (§Operational §5). */
export function RuleStateControl({
  ruleId,
  title,
  enabled,
}: {
  ruleId: string;
  title: string;
  enabled: boolean;
}) {
  const { pending, message, run } = useControl();
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState("");
  const verb = enabled ? "disable" : "enable";
  const label = enabled ? "Disable" : "Enable";
  return (
    <div className="flex flex-col gap-1.5">
      {!open && (
        <Button variant="secondary" size="sm" onClick={() => setOpen(true)}>
          {label}
        </Button>
      )}
      {open && (
        <div className="flex min-w-[18rem] flex-col gap-2">
          <textarea
            aria-label={`Reason for ${verb === "disable" ? "disabling" : "enabling"} ${title}`}
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            rows={2}
            className="cg-input min-h-[3.5rem] py-1.5"
          />
          {enabled && (
            <p data-testid="disable-warning" className="text-[12px] text-ink-muted">
              Detection stops for this rule in the org: no alert is stored for what it would match,
              and the events received while it is disabled are never evaluated by it, even after it
              is enabled again. A suppression without conditions stores its alerts instead.
            </p>
          )}
          <div className="flex gap-2">
            <Button
              variant={enabled ? "danger" : "primary"}
              size="sm"
              disabled={pending || !reasonAccepted(reason)}
              onClick={() =>
                run(`/api/rules/${ruleId}/state`, { enabled: !enabled, reason }, () => {
                  setOpen(false);
                  setReason("");
                })
              }
            >
              {`Confirm ${verb}`}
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
      <Refusal message={message} />
    </div>
  );
}

/** An active suppression's revocation, confirmed first. */
export function SuppressionRevoke({ suppressionId }: { suppressionId: string }) {
  const { pending, message, run } = useControl();
  const [open, setOpen] = useState(false);
  return (
    <div className="flex flex-col gap-1.5">
      {!open && (
        <Button variant="secondary" size="sm" onClick={() => setOpen(true)}>
          Revoke
        </Button>
      )}
      {open && (
        <div className="flex flex-col gap-2">
          <p className="text-[12px] text-ink-muted">
            Its rule's matches alert again from the next detection cycle. The alerts it marked stay
            suppressed.
          </p>
          <div className="flex gap-2">
            <Button
              variant="danger"
              size="sm"
              disabled={pending}
              onClick={() =>
                run(`/api/suppressions/${suppressionId}/revoke`, {}, () => setOpen(false))
              }
            >
              Confirm revocation
            </Button>
            <Button variant="ghost" size="sm" disabled={pending} onClick={() => setOpen(false)}>
              Cancel
            </Button>
          </div>
        </div>
      )}
      <Refusal message={message} />
    </div>
  );
}

/** An active suppression's expiry: `days` from now, at most 90 days after its creation. */
export function SuppressionExpiryControl({ suppressionId }: { suppressionId: string }) {
  const { pending, message, run } = useControl();
  const [open, setOpen] = useState(false);
  const [days, setDays] = useState("7");
  const n = Number(days);
  const valid = Number.isInteger(n) && n >= 1 && n <= 90;
  return (
    <div className="flex flex-col gap-1.5">
      {!open && (
        <Button variant="secondary" size="sm" onClick={() => setOpen(true)}>
          Change expiry
        </Button>
      )}
      {open && (
        <div className="flex items-center gap-2">
          <input
            type="number"
            aria-label="Days from now"
            min={1}
            max={90}
            value={days}
            onChange={(e) => setDays(e.target.value)}
            className="cg-input cg-input-sm w-[6rem]"
          />
          <Button
            size="sm"
            disabled={pending || !valid}
            onClick={() =>
              run(`/api/suppressions/${suppressionId}/expiry`, { days: n }, () => setOpen(false))
            }
          >
            Save expiry
          </Button>
          <Button variant="ghost" size="sm" disabled={pending} onClick={() => setOpen(false)}>
            Cancel
          </Button>
        </div>
      )}
      <Refusal message={message} />
    </div>
  );
}

/**
 * A suppression's creation (§Operational §7): the conditions of the rule's class alone, each with
 * its checkbox and its value, `days` from 1 to 90 (30 by default) and a reason. From an alert's
 * page, `prefill` holds its matched attributes and its agent, checked; an address can be widened
 * to a network. With no condition checked, the form asks to confirm that every alert of the rule
 * in the org will be suppressed before it posts.
 */
export function SuppressionForm({
  name,
  ruleId,
  classUid,
  prefill = {},
  note,
}: {
  name: string;
  ruleId: string;
  classUid: number;
  prefill?: Partial<Record<ConditionKey, string>>;
  note: string;
}) {
  const { pending, message, setMessage, run } = useControl();
  const keys = conditionsOfClass(classUid);
  const [values, setValues] = useState<Record<string, string>>(() =>
    Object.fromEntries(keys.map((k) => [k, prefill[k] ?? ""])),
  );
  const [checked, setChecked] = useState<Record<string, boolean>>(() =>
    Object.fromEntries(keys.map((k) => [k, (prefill[k] ?? "") !== ""])),
  );
  const [days, setDays] = useState("30");
  const [reason, setReason] = useState("");
  const [confirming, setConfirming] = useState(false);
  const [created, setCreated] = useState(false);

  const chosen = keys.filter((k) => checked[k]);

  function submit(confirmed: boolean) {
    setCreated(false);
    const n = Number(days);
    if (!Number.isInteger(n) || n < 1 || n > 90) {
      setMessage("Give 1 to 90 days.");
      return;
    }
    if (!reasonAccepted(reason)) {
      setMessage("Give a reason of 1 to 500 characters.");
      return;
    }
    if (chosen.some((k) => (values[k] ?? "") === "")) {
      setMessage("Give a value for each checked condition.");
      return;
    }
    if (chosen.length === 0 && !confirmed) {
      setMessage(undefined);
      setConfirming(true);
      return;
    }
    const conditions = Object.fromEntries(chosen.map((k) => [k, values[k] ?? ""]));
    void run("/api/suppressions", { rule_id: ruleId, conditions, days: n, reason }, () => {
      setConfirming(false);
      setReason("");
      setCreated(true);
    });
  }

  return (
    <form
      aria-label={name}
      className="cg-panel flex flex-col gap-3 p-4"
      onSubmit={(e) => {
        e.preventDefault();
        submit(false);
      }}
    >
      <h2 className="cg-display text-[15px]">{name}</h2>
      <div className="flex flex-col gap-2">
        {keys.map((k) => (
          <div key={k} className="flex flex-wrap items-center gap-2">
            <input
              type="checkbox"
              aria-label={CONDITION_LABELS[k]}
              checked={checked[k] ?? false}
              onChange={(e) => {
                setConfirming(false);
                setChecked({ ...checked, [k]: e.target.checked });
              }}
            />
            <span className="w-[9rem] text-[12.5px] text-ink-muted">{CONDITION_LABELS[k]}</span>
            <input
              type="text"
              translate="no"
              aria-label={`${CONDITION_LABELS[k]} value`}
              value={values[k] ?? ""}
              placeholder={k === "src_ip" || k === "dst_ip" ? "10.0.0.5 or 10.0.0.0/24" : undefined}
              onChange={(e) => setValues({ ...values, [k]: e.target.value })}
              className="cg-input cg-input-sm cg-data min-w-[22rem] flex-1"
            />
          </div>
        ))}
      </div>
      <div className="flex flex-wrap items-end gap-3">
        <label className="cg-label">
          Days
          <input
            type="number"
            aria-label="Days"
            min={1}
            max={90}
            value={days}
            onChange={(e) => setDays(e.target.value)}
            className="cg-input cg-input-sm w-[6rem]"
          />
        </label>
        <label className="cg-label min-w-[20rem] flex-1">
          Reason
          <textarea
            aria-label="Reason"
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            rows={2}
            className="cg-input min-h-[3.5rem] py-1.5"
          />
        </label>
      </div>
      <p data-testid="suppress-note" className="text-[12px] text-ink-muted">
        {note}
      </p>
      {confirming ? (
        <div data-testid="suppress-everything" className="flex flex-col gap-2">
          <p className="cg-refusal">
            Every alert of this rule in the org will be suppressed, on every host, until the
            suppression expires or is revoked. Its alerts are still stored and listed.
          </p>
          <div className="flex gap-2">
            <Button
              type="button"
              variant="danger"
              size="sm"
              disabled={pending}
              onClick={() => submit(true)}
            >
              Suppress every alert of the rule
            </Button>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              disabled={pending}
              onClick={() => setConfirming(false)}
            >
              Cancel
            </Button>
          </div>
        </div>
      ) : (
        <div className="flex gap-2">
          <Button type="button" size="sm" disabled={pending} onClick={() => submit(false)}>
            Suppress
          </Button>
        </div>
      )}
      {created && (
        <output className="text-[12.5px] text-ink-muted">The suppression was created.</output>
      )}
      <Refusal message={message} />
    </form>
  );
}
