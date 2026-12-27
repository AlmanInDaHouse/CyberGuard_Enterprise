/**
 * The texts the checker is tried on (SPEC-038, aifilter_ac_002), written by hand from §Data contracts §2
 * and not by the filter: one of each class with every field, in the order of the table.
 */
export type Class = "process" | "network" | "logon";

export const ACCEPTED: Record<Class, string> = {
  process: [
    "class: process",
    "activity: launch",
    "seen: few",
    "part_of_day: night",
    "computer: <host-1>",
    "user: <sid-1 local-system>",
    "image: %WINDIR%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "name: pwsh.exe",
    "parent_image: %WINDIR%\\explorer.exe",
    'command_line: powershell -NoProfile -c "Get-Date"',
    "decoded: Get-Date",
    "decoded: Get-Process",
    "flags: command_line_redacted, mixed_case",
  ].join("\n"),
  network: [
    "class: network",
    "activity: open",
    "seen: never",
    "part_of_day: working-hours",
    "computer: <host-1>",
    "image: unknown",
    "direction: outbound",
    "protocol: tcp",
    "source: <address-1 private>",
    "source_port: dynamic",
    "destination: <address-2 public>",
    "destination_port: 443",
    "flags: hidden_characters",
  ].join("\n"),
  logon: [
    "class: logon",
    "activity: logon",
    "seen: many",
    "part_of_day: weekend",
    "computer: <host-1>",
    "source: <address-1 public>",
    "logon_type: 10 remote-interactive",
    "outcome: failure",
    "status: 0xc000006d",
    "sub_status: 0xc000006a",
    "auth: Negotiate",
    "workstation: <host-2>",
    "account: <user-1>",
    "account_id: <sid-1 other>",
    "flags: own_name_is_listed",
  ].join("\n"),
};

const keyOf = (line: string): string => line.slice(0, line.indexOf(": "));

/** The text with another value in a field; the first of that name. */
export function put(text: string, key: string, value: string): string {
  const lines = text.split("\n");
  const at = lines.findIndex((l) => keyOf(l) === key);
  if (at < 0) throw new Error(`the text has no ${key}`);
  lines[at] = `${key}: ${value}`;
  return lines.join("\n");
}

/** The text without the lines of a field. */
export const without = (text: string, key: string): string =>
  text
    .split("\n")
    .filter((l) => keyOf(l) !== key)
    .join("\n");

/** §2's table, in its order. */
export const ORDER = [
  "class",
  "activity",
  "seen",
  "part_of_day",
  "computer",
  "user",
  "image",
  "name",
  "parent_image",
  "command_line",
  "decoded",
  "direction",
  "protocol",
  "source",
  "source_port",
  "destination",
  "destination_port",
  "logon_type",
  "outcome",
  "status",
  "sub_status",
  "auth",
  "workstation",
  "account",
  "account_id",
  "flags",
] as const;

/** The text with one more line, at the place the order gives it. */
export function insert(text: string, added: string): string {
  const lines = text.split("\n");
  const rank = (l: string): number => ORDER.indexOf(keyOf(l) as (typeof ORDER)[number]);
  const at = lines.findIndex((l) => rank(l) > rank(added));
  lines.splice(at < 0 ? lines.length : at, 0, added);
  return lines.join("\n");
}

/** Every field of §2 with a value that its own class accepts. */
export const FIELD_VALUES: [Class, string][] = (
  Object.entries(ACCEPTED) as [Class, string][]
).flatMap(([c, text]) => text.split("\n").map((l): [Class, string] => [c, l]));

export { keyOf };
