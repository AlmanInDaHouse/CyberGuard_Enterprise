"use client";

import { AuthenticatorCode, CODES_LIMITED, CODE_REFUSED } from "@/components/authenticator-code";
import { Button } from "@/components/ui/button";
import { reasonAccepted } from "@/lib/api/agents";
import { postJson } from "@/lib/client-post";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { type FormEvent, type ReactNode, useEffect, useId, useRef, useState } from "react";

// SPEC-037 §Operational §10: the form every order has, whatever it orders: what will happen, given
// by the order's own component, then the reason, the authenticator's code and the confirmation. It
// posts to the dashboard's handler, and nothing is sent before the confirmation. The code is held
// here alone and cleared once sent, whatever the answer: the api uses an accepted one up even when
// the order is then refused.

/** A refusal as the form shows it; `unsure` when the order may have been given all the same. */
type Refused = { text: string; unsure: boolean };

const UNSURE: Refused = {
  text: "The service did not confirm it, and the order may have been given. Before you order again,",
  unsure: true,
};

/** What the form says for a refusal of the handler. `named` gives the words of the codes that the
 *  order alone has. */
function refusal(
  status: number,
  code: string | undefined,
  named: (status: number, code: string | undefined) => string | undefined,
): Refused {
  const said = (text: string): Refused => ({ text, unsure: false });
  if (code === "totp_rejected") return said(`${CODE_REFUSED}.`);
  const own = named(status, code);
  if (own !== undefined) return said(own);
  if (status === 429) return said(`${CODES_LIMITED}.`);
  if (status === 400) {
    return said("Give a reason of 1 to 500 characters and the code's six digits.");
  }
  if (status === 403) return said("The request was refused.");
  return UNSURE;
}

/** A title that takes the focus when it appears. The button that opened a form is gone by then, or
 *  far from it in a long list or a wide table: a screen reader reads the title, and the page scrolls
 *  to it both ways. */
export function FocusedTitle({ children }: { children: ReactNode }) {
  const title = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    title.current?.focus({ preventScroll: true });
    // Absent under jsdom.
    title.current?.scrollIntoView?.({ block: "nearest", inline: "nearest" });
  }, []);
  return (
    <h3 ref={title} tabIndex={-1} className="scroll-mt-28 text-[15px] font-bold outline-none">
      {children}
    </h3>
  );
}

export function OrderForm({
  name,
  path,
  body,
  confirm,
  danger = false,
  named = () => undefined,
  onOrdered,
  onCancel,
  children,
}: {
  /** The form's title and accessible name. */
  name: string;
  /** The dashboard's handler, and what the order names; the reason and the code are added. */
  path: string;
  body: Record<string, unknown>;
  confirm: string;
  /** The order takes something away. */
  danger?: boolean;
  named?: (status: number, code: string | undefined) => string | undefined;
  /** The answer of an order given; false when it is not one the caller reads. */
  onOrdered: (answer: unknown) => boolean;
  onCancel: () => void;
  /** What will happen, in plain words. */
  children: ReactNode;
}) {
  const router = useRouter();
  const id = useId();
  const [reason, setReason] = useState("");
  const [code, setCode] = useState("");
  const [pending, setPending] = useState(false);
  const [refused, setRefused] = useState<Refused | undefined>();

  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setPending(true);
    setRefused(undefined);
    const res = await postJson(path, { ...body, reason, totp_code: code });
    setPending(false);
    setCode("");
    if (res.status === 401) {
      router.push("/login");
      return;
    }
    if ((res.status === 200 || res.status === 201) && onOrdered(res.body)) {
      router.refresh();
      return;
    }
    const error = (res.body as { error?: unknown } | undefined)?.error;
    const said = refusal(res.status, typeof error === "string" ? error : undefined, named);
    setRefused(said);
    if (said.unsure) router.refresh();
  }

  return (
    <form
      aria-label={name}
      translate="yes"
      onSubmit={submit}
      className="flex max-w-[44rem] flex-col gap-4 text-[13px]"
    >
      <FocusedTitle>{name}</FocusedTitle>
      {children}
      <label className="cg-label" htmlFor={`${id}-reason`}>
        Reason
        <textarea
          id={`${id}-reason`}
          value={reason}
          onChange={(e) => setReason(e.target.value)}
          rows={2}
          className="cg-input min-h-[3.5rem] w-full py-1.5"
        />
      </label>
      <AuthenticatorCode
        id={`${id}-code`}
        value={code}
        onChange={setCode}
        className="cg-input w-40"
      />
      {refused !== undefined && (
        <p role="alert" className="cg-refusal">
          <span>
            {refused.text}
            {refused.unsure && (
              <>
                {" "}
                <Link href="/response" className="cg-link">
                  read the orders
                </Link>
                .
              </>
            )}
          </span>
        </p>
      )}
      <div className="flex flex-wrap gap-2">
        <Button
          type="submit"
          variant={danger ? "danger" : "primary"}
          size="sm"
          disabled={pending || !reasonAccepted(reason)}
        >
          {confirm}
        </Button>
        <Button variant="ghost" size="sm" disabled={pending} onClick={onCancel}>
          Cancel
        </Button>
      </div>
    </form>
  );
}
