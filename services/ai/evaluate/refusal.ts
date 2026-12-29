/**
 * What the tool says when it does not go on. Its message is the tool's own words: a name of a file of
 * its own, a count, and never the key, a line, a path or a name of an event.
 */

/** Something is missing or not allowed. Nothing was sent, or nothing more is. */
export class Refusal extends Error {
  constructor(message: string) {
    super(message);
    this.name = "Refusal";
  }
}

/** The arguments make no command: the usage line follows. */
export class WrongArgument extends Refusal {
  constructor(message: string) {
    super(message);
    this.name = "WrongArgument";
  }
}

/** An error's name and code, and where it was raised. Its message can quote what it failed on, so it is
 *  not written. */
export function nameOf(e: unknown): string {
  if (!(e instanceof Error)) return "unknown error";
  const { code } = e as { code?: unknown };
  const at = /([\w.-]+\.(?:ts|js|mjs|cjs)):(\d+):\d+\)?$/m.exec(e.stack ?? "");
  return [
    e.name,
    typeof code === "string" || typeof code === "number" ? code : "",
    at ? `(${at[1]}:${at[2]})` : "",
  ]
    .filter((word) => word !== "")
    .join(" ");
}
