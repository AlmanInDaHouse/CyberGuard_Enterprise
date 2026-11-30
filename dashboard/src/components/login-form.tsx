"use client";

import { AuthFrame } from "@/components/auth-frame";
import { Button } from "@/components/ui/button";
import { useRouter } from "next/navigation";
import { type FormEvent, useEffect, useState } from "react";

/** What the view says for each answer of `/api/auth/login` (SPEC-009's second
 *  Amendment 2026-10-15, item 7). Any other answer, or none, is the service's. */
const MESSAGES: Record<number, string> = {
  400: "Check the fields",
  401: "Sign-in failed",
  403: "The request was refused",
  429: "Too many attempts; try again later",
};
const UNAVAILABLE = "The service is unavailable";

const SIGNED_OUT_NOTICE =
  "This browser is signed out; the server may keep the session until it expires.";

/**
 * Login view — email, password and TOTP code, posted as JSON to the dashboard's own
 * `/api/auth/login`, which sets the session cookies (item 3). On success it navigates to
 * the incidents; otherwise it shows a message by status and keeps the email address.
 */
export function LoginForm({ signedOutNotice = false }: { signedOutNotice?: boolean }) {
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [totp, setTotp] = useState("");
  const [message, setMessage] = useState<string | undefined>();
  const [pending, setPending] = useState(false);

  // Going back from here shows no incident the router cached for an earlier session.
  useEffect(() => {
    router.refresh();
  }, [router]);

  async function onSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setPending(true);
    setMessage(undefined);
    let status = 0;
    try {
      const res = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ email, password, totp_code: totp }),
      });
      status = res.status;
    } catch {
      status = 0;
    }
    if (status === 200) {
      router.push("/incidents");
      return;
    }
    setPassword("");
    setTotp("");
    setMessage(MESSAGES[status] ?? UNAVAILABLE);
    setPending(false);
  }

  return (
    <AuthFrame kicker="CyberGuard SOC" title="Sign in">
      {signedOutNotice && (
        <output className="block rounded border border-notice/40 bg-notice-soft px-3 py-2 text-[13px]">
          {SIGNED_OUT_NOTICE}
        </output>
      )}
      <form className="flex flex-col gap-4" onSubmit={onSubmit}>
        <label className="cg-label" htmlFor="email">
          Email
          <input
            id="email"
            type="email"
            autoComplete="username"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            className="cg-input"
          />
        </label>
        <label className="cg-label" htmlFor="password">
          Password
          <input
            id="password"
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="cg-input"
          />
        </label>
        <label className="cg-label" htmlFor="totp">
          Authenticator code
          <input
            id="totp"
            inputMode="numeric"
            autoComplete="one-time-code"
            value={totp}
            onChange={(e) => setTotp(e.target.value)}
            className="cg-input"
          />
        </label>
        {message && (
          <p role="alert" className="cg-refusal">
            {message}
          </p>
        )}
        <Button type="submit" disabled={pending} className="mt-1 h-10">
          Sign in
        </Button>
      </form>
      <p className="cg-quiet border-t border-line pt-4">
        A new account starts from an invitation an admin issues.
      </p>
    </AuthFrame>
  );
}
