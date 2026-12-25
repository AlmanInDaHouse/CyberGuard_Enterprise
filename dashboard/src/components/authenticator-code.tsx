/**
 * The field of an act that takes the signed-in user's own code (SPEC-037 §Operational §2 and
 * §10), as the password change's form has it. The act's form holds the value, in its memory
 * alone, and clears it once sent: the api uses an accepted code up.
 */
export function AuthenticatorCode({
  id,
  value,
  onChange,
  className = "cg-input",
}: {
  id: string;
  value: string;
  onChange: (code: string) => void;
  className?: string;
}) {
  return (
    <label className="cg-label" htmlFor={id}>
      Authenticator code
      <input
        id={id}
        inputMode="numeric"
        autoComplete="one-time-code"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className={className}
      />
    </label>
  );
}

/** What a form says of a code the api refused: `403 totp_rejected`, or its `429`. */
export const CODE_REFUSED =
  "The code was not accepted: it is wrong or already used. Give the authenticator's next code";
export const CODES_LIMITED = "Too many codes were refused; try again 15 minutes after the last one";
