import { readFileSync, readdirSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import type { Ajv2020 as Ajv2020Class } from "ajv/dist/2020.js";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import {
  type WireEvent,
  enrolledAs,
  refusedWhole,
  sshLogon,
  sshRefusal,
  storedRows,
  sudoUse,
  wireEvents,
  without,
} from "./helpers/platform.js";
import { type RenewHarness, startRenewHarness } from "./helpers/renew.js";
import { heartbeat } from "./helpers/response.js";
import type { AgentIdentity } from "./helpers/test-client.js";

// SPEC-042 platform_ac_004 (the outcome, by platform), part B: §Data contracts §4 but for its user,
// the outcome of a refusal, the service, the account that sudo turns into, and what each one may
// not have; the columns they are stored in; and CGES's two examples.

const CGES = join(
  dirname(fileURLToPath(import.meta.url)),
  "..",
  "..",
  "..",
  "schemas",
  "cges",
  "v0.1",
);

let config: Config;
let harness: RenewHarness;
let linux: AgentIdentity;

beforeAll(async () => {
  config = inject("ingestConfig");
  harness = await startRenewHarness(config);
  // Its every request is refused: nothing of it is ever stored.
  linux = await enrolledAs(harness, config, "linux");
});

afterAll(async () => {
  await harness?.close();
});

/** The rows of `events` as an agent of Linux has them stored, in their order. */
async function stored(events: WireEvent[]): Promise<Record<string, unknown>[]> {
  const identity = await enrolledAs(harness, config, "linux");
  expect(await heartbeat(harness, identity, { events })).toEqual({
    status: 200,
    body: { status: "ok" },
  });
  const rows = new Map(
    (await storedRows(config, "cges_events", identity.agentId)).map((r) => [r.event_id, r]),
  );
  return events.map((e) => rows.get(e.event_id) ?? {});
}

/** What §4 writes of a row, by its columns. */
const columns = (row: Record<string, unknown>) =>
  Object.fromEntries(
    [
      "platform",
      "status_id",
      "logon_service",
      "logon_outcome",
      "logon_target_user",
      "logon_type_id",
      "auth_protocol",
      "auth_protocol_id",
      "src_ip",
      "src_hostname",
      "status_code",
      "status_detail",
      "elevated_token",
    ].map((name) => [name, row[name]]),
  );
/** What Windows alone has, empty in every row of Linux. */
const NOT_WINDOWS = { src_hostname: "", status_code: "", status_detail: "", elevated_token: null };

test("platform_ac_004: each of the four words is stored, and nothing for an accepted logon", async () => {
  const withheld = { uid: "-", name: "<withheld>", domain: "-" };
  const rows = await stored([
    // A member that §4 does not name is dropped: the source's host name is Windows' alone.
    sshLogon({ src_endpoint: { ip: "192.0.2.42", hostname: "PLATFORM-WS" }, command: "a" }),
    sshRefusal({ cg_logon_outcome: "no_such_account", user: withheld, auth_protocol: "-" }),
    sshRefusal(),
    sshRefusal({ cg_logon_outcome: "not_allowed", auth_protocol: "keyboard-interactive/pam" }),
    without(sshRefusal({ cg_logon_outcome: "unknown" }), "src_endpoint"),
  ]);
  const ssh = {
    ...NOT_WINDOWS,
    platform: "linux",
    logon_service: "ssh",
    logon_target_user: "",
    logon_type_id: 10,
    auth_protocol_id: 99,
    src_ip: "192.0.2.42",
  };
  expect(rows.map(columns)).toEqual([
    { ...ssh, status_id: 1, logon_outcome: "", auth_protocol: "publickey" },
    { ...ssh, status_id: 2, logon_outcome: "no_such_account", auth_protocol: "-" },
    { ...ssh, status_id: 2, logon_outcome: "wrong_credential", auth_protocol: "password" },
    {
      ...ssh,
      status_id: 2,
      logon_outcome: "not_allowed",
      auth_protocol: "keyboard-interactive/pam",
    },
    { ...ssh, status_id: 2, logon_outcome: "unknown", auth_protocol: "password", src_ip: "" },
  ]);
});

test("platform_ac_004: the account that sudo turned into is stored, withheld and not known too", async () => {
  const long = "a".repeat(256);
  const rows = await stored([
    sudoUse(),
    sudoUse({ cg_target_user: { name: "<withheld>" } }),
    sudoUse({ cg_target_user: { name: "-" } }),
    sudoUse({ cg_target_user: { name: long } }),
    sudoUse({ status_id: 2, cg_logon_outcome: "wrong_credential" }),
  ]);
  const sudo = {
    ...NOT_WINDOWS,
    platform: "linux",
    status_id: 1,
    logon_service: "sudo",
    logon_outcome: "",
    logon_type_id: 99,
    auth_protocol: "-",
    auth_protocol_id: 0,
    src_ip: "",
  };
  expect(rows.map(columns)).toEqual([
    { ...sudo, logon_target_user: "platform.target" },
    { ...sudo, logon_target_user: "<withheld>" },
    { ...sudo, logon_target_user: "-" },
    { ...sudo, logon_target_user: long },
    {
      ...sudo,
      status_id: 2,
      logon_outcome: "wrong_credential",
      logon_target_user: "platform.target",
    },
  ]);
});

const INVALID: [string, () => WireEvent][] = [
  ["a fifth word", () => sshRefusal({ cg_logon_outcome: "locked" })],
  ["a refusal with none", () => without(sshRefusal(), "cg_logon_outcome")],
  ["an accepted logon with one", () => sshLogon({ cg_logon_outcome: "unknown" })],
  ["status_code", () => sshRefusal({ status_code: "0xc000006d" })],
  ["status_detail", () => sshRefusal({ status_detail: "0xc000006a" })],
  ["cg_elevated_token", () => sshLogon({ cg_elevated_token: false })],
  ["no_such_account and a name", () => sshRefusal({ cg_logon_outcome: "no_such_account" })],
  [
    "no_such_account and -",
    () =>
      sshRefusal({
        cg_logon_outcome: "no_such_account",
        user: { uid: "-", name: "-", domain: "-" },
      }),
  ],
  [
    "a refused sudo of no_such_account and a name",
    () => sudoUse({ status_id: 2, cg_logon_outcome: "no_such_account" }),
  ],
  ["a sudo with no target", () => without(sudoUse(), "cg_target_user")],
  ["a sudo with an address", () => sudoUse({ src_endpoint: { ip: "192.0.2.42" } })],
  ["a sudo of ssh's type", () => sudoUse({ logon_type_id: 10 })],
  ["a sudo with a method", () => sudoUse({ auth_protocol: "password" })],
  ["a sudo of ssh's protocol id", () => sudoUse({ auth_protocol_id: 99 })],
  [
    "a sudo's target of 257 characters",
    () => sudoUse({ cg_target_user: { name: "a".repeat(257) } }),
  ],
  ["ssh with a target", () => sshLogon({ cg_target_user: { name: "platform.target" } })],
  ["ssh of sudo's type", () => sshLogon({ logon_type_id: 99 })],
  ["ssh of sudo's protocol id", () => sshLogon({ auth_protocol_id: 0 })],
  ["a method in capitals", () => sshLogon({ auth_protocol: "Password" })],
  ["a method of 65 characters", () => sshLogon({ auth_protocol: "a".repeat(65) })],
  ["an address that is not one", () => sshLogon({ src_endpoint: { ip: "platform.linux" } })],
  ["a third service", () => sshLogon({ service: { name: "login" } })],
  [
    "a domain",
    () => sshLogon({ user: { uid: "1000", name: "platform.linux", domain: "PLATFORM" } }),
  ],
  [
    "a name of 257 characters",
    () => sshLogon({ user: { uid: "1000", name: "a".repeat(257), domain: "-" } }),
  ],
  ["a third status", () => sshRefusal({ status_id: 3 })],
];

test.each(INVALID)(
  "platform_ac_004: from linux, %s is refused, with the good ones beside it",
  async (_name, event) => {
    const line = await refusedWhole(harness, config, linux, [sshLogon(), sudoUse(), event()]);
    expect(line).toMatchObject({ level: 40, reason: "invalid_request", response_status: 400 });
  },
);

test("platform_ac_004: a refusal of windows still needs its two codes, and says no service", async () => {
  const windows = await enrolledAs(harness, config, "windows");
  const failure = wireEvents()[3] as WireEvent;
  for (const event of [
    without(failure, "status_code"),
    without(failure, "status_detail"),
    { ...without(without(failure, "status_code"), "status_detail"), cg_logon_outcome: "unknown" },
    { ...failure, service: { name: "ssh" } },
  ]) {
    const line = await refusedWhole(harness, config, windows, [event]);
    expect(line).toMatchObject({ reason: "invalid_request" });
  }
  expect((await heartbeat(harness, windows, { events: [failure] })).status).toBe(200);
  const [row] = await storedRows(config, "cges_events", windows.agentId);
  expect(row).toMatchObject({
    platform: "windows",
    status_code: "0xc000006d",
    status_detail: "0xc000006a",
    logon_service: "",
    logon_outcome: "",
    logon_target_user: "",
  });
});

test("platform_ac_004: CGES's example of each service validates, and an agent of Linux has it stored", async () => {
  const { Ajv2020 } = createRequire(import.meta.url)("ajv/dist/2020") as {
    Ajv2020: typeof Ajv2020Class;
  };
  const ajv = new Ajv2020({ strict: false, validateFormats: false });
  const read = (...path: string[]) =>
    JSON.parse(readFileSync(join(CGES, ...path), "utf8")) as Record<string, unknown>;
  for (const dir of ["common", "objects", "classes"]) {
    for (const file of readdirSync(join(CGES, dir))) ajv.addSchema(read(dir, file));
  }
  const validate = ajv.compile(read("event.json"));
  const examples = ["10_auth_ssh_refused.json", "11_auth_sudo.json"].map((file) =>
    read("examples", file),
  );
  for (const example of examples) {
    expect(validate(example), JSON.stringify(validate.errors)).toBe(true);
    // The schema has the members of its own: a word that is not one of the four is refused there too.
    expect(validate({ ...example, cg_logon_outcome: "locked" })).toBe(false);
    expect(validate({ ...example, service: {} })).toBe(false);
    expect(validate({ ...example, cg_target_user: {} })).toBe(false);
  }
  const rows = await stored(examples as WireEvent[]);
  expect(rows.map((r) => [r.logon_service, r.logon_outcome, r.logon_target_user])).toEqual([
    ["ssh", "no_such_account", ""],
    ["sudo", "", "root"],
  ]);
});
