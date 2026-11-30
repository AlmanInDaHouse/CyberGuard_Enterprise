"use client";

import { AuthFrame } from "@/components/auth-frame";
import { QrCode } from "@/components/qr-code";
import { Button } from "@/components/ui/button";
import Link from "next/link";
import { type FormEvent, useEffect, useRef, useState } from "react";

/** An invitation as the api writes it: base64url, bounded as the api's schema bounds it. */
const INVITATION = /^[A-Za-z0-9_-]{1,256}$/;

const UNAVAILABLE = "The service is unavailable";
const TOO_MANY = "Too many attempts; try again later";

const SECRET_MESSAGES: Record<number, string> = {
  401: "This invitation is not valid: it expired, was used or was withdrawn. Ask an admin for a new one.",
  429: TOO_MANY,
};

const COMPLETE_MESSAGES: Record<number, string> = {
  400: "Check the fields: a password has 12 to 128 characters, a letter and a digit",
  401: "The code was not accepted, or the invitation is no longer valid",
  429: TOO_MANY,
};

type Setup = { email: string; provisioning_uri: string };

type State =
  | { step: "reading" }
  | { step: "no-invitation" }
  | { step: "refused"; message: string }
  | { step: "setup"; token: string; setup: Setup }
  | { step: "done" };

const inputClass = "cg-input";

/** POST a JSON body to one of the dashboard's invitation handlers; `null` when it did not
 *  answer. */
async function post(path: string, body: unknown): Promise<Response | null> {
  try {
    return await fetch(path, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
  } catch {
    return null;
  }
}

/**
 * `/invitation` (SPEC-026 §Operational §3 and §9, dash_ac_011). The invitation arrives in the
 * address's fragment, which reaches no server; the page reads it once, removes it from the
 * address bar, and keeps it in memory alone. It asks the dashboard's `/api/invitations/totp`
 * for a secret, with the invitation in the body, shows the provisioning URI as a QR code and as
 * text, and completes the invitation with the chosen password and a code of that secret. A
 * reload, whose address holds no invitation, asks for nothing; opening the link again shows a
 * new secret (Decision record 6).
 */
export function InvitationForm() {
  const [state, setState] = useState<State>({ step: "reading" });
  const [password, setPassword] = useState("");
  const [repeat, setRepeat] = useState("");
  const [code, setCode] = useState("");
  const [message, setMessage] = useState<string | undefined>();
  const [pending, setPending] = useState(false);
  // React's strict mode runs an effect twice: the invitation is read, and a secret asked for,
  // once.
  const started = useRef(false);

  useEffect(() => {
    if (started.current) return;
    started.current = true;
    const fragment = window.location.hash.slice(1);
    window.history.replaceState(null, "", window.location.pathname + window.location.search);
    if (!INVITATION.test(fragment)) {
      setState({ step: "no-invitation" });
      return;
    }
    const token = fragment;
    void (async () => {
      const res = await post("/api/invitations/totp", { token });
      if (res?.status === 200) {
        const setup = (await res.json()) as Setup;
        setState({ step: "setup", token, setup });
        return;
      }
      setState({
        step: "refused",
        message: (res && SECRET_MESSAGES[res.status]) ?? UNAVAILABLE,
      });
    })();
  }, []);

  async function onSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (state.step !== "setup") return;
    setMessage(undefined);
    if (password !== repeat) {
      setMessage("The passwords differ");
      return;
    }
    setPending(true);
    const res = await post("/api/invitations/complete", {
      token: state.token,
      password,
      totp_code: code,
    });
    setPassword("");
    setRepeat("");
    setCode("");
    setPending(false);
    if (res?.status === 204) {
      setState({ step: "done" });
      return;
    }
    setMessage((res && COMPLETE_MESSAGES[res.status]) ?? UNAVAILABLE);
  }

  return (
    <AuthFrame kicker="CyberGuard SOC" title="Your invitation">
      {state.step === "reading" && <p className="cg-quiet">Reading the invitation…</p>}
      {state.step === "no-invitation" && (
        <p className="cg-quiet">
          This page holds no invitation. Open the invitation's link again, as the admin gave it to
          you.
        </p>
      )}
      {state.step === "refused" && (
        <p role="alert" className="cg-refusal">
          {state.message}
        </p>
      )}
      {state.step === "done" && (
        <p className="cg-quiet">
          Your account is ready.{" "}
          <Link href="/login" className="cg-link font-semibold text-ink">
            Sign in
          </Link>
        </p>
      )}
      {state.step === "setup" && (
        <>
          <p className="cg-quiet">
            The account: <span className="font-semibold text-ink">{state.setup.email}</span>
          </p>
          <p className="cg-quiet">
            Scan the code with your authenticator app, or enter the text below in it. Opening the
            link again shows a new code, which replaces this one.
          </p>
          <QrCode
            text={state.setup.provisioning_uri}
            label="QR code of the authenticator's setup"
          />
          <code className="cg-data block break-all rounded border border-line bg-sunken p-2.5 text-[11px] text-ink-muted">
            {state.setup.provisioning_uri}
          </code>
          <form className="flex flex-col gap-4" onSubmit={onSubmit}>
            <label className="cg-label" htmlFor="invitation-password">
              Password
              <input
                id="invitation-password"
                type="password"
                autoComplete="new-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className={inputClass}
              />
            </label>
            <label className="cg-label" htmlFor="invitation-repeat">
              Repeat the password
              <input
                id="invitation-repeat"
                type="password"
                autoComplete="new-password"
                value={repeat}
                onChange={(e) => setRepeat(e.target.value)}
                className={inputClass}
              />
            </label>
            <label className="cg-label" htmlFor="invitation-totp">
              Authenticator code
              <input
                id="invitation-totp"
                inputMode="numeric"
                autoComplete="one-time-code"
                value={code}
                onChange={(e) => setCode(e.target.value)}
                className={inputClass}
              />
            </label>
            {message && (
              <p role="alert" className="cg-refusal">
                {message}
              </p>
            )}
            <Button type="submit" disabled={pending}>
              Complete the invitation
            </Button>
          </form>
        </>
      )}
    </AuthFrame>
  );
}
