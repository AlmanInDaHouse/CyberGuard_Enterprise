import type { FastifyInstance } from "fastify";
import pg from "pg";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import { buildApp } from "../src/app.js";
import { createUserFromCli } from "../src/cli/create-user.js";
import type { Config } from "../src/config.js";
import { openValue } from "../src/sealed.js";
import { buildServices } from "../src/services.js";
import { currentTotp, freshCode, totpAt } from "./helpers/db.js";
import {
  type LoggedPostgres,
  commandSealingKey,
  forensicSealingKey,
  keyForms,
  openForensic,
  startLoggedPostgres,
  totpKey,
} from "./helpers/sealed.js";

// sealed_ac_002 — SPEC-028 §Operational §1: no passphrase, key or plaintext secret reaches
// Postgres. A Postgres of the test's own logs every statement with its parameters, set as its
// superuser for the test's database. Two starts of the api, the create-user command, a login
// for that user, one for an unknown address, an invitation's TOTP request and its completion,
// a TOTP confirmation and a password change; then the server's log holds none of the
// passphrases, the derived keys, the forensic key's or the command key's base64 or the TOTP
// secrets, and does hold the test's marker parameter. Each stored secret's first byte is 0x01.

const PASSWORD = "Sealed-002-passw0rd";
const NEW_PASSWORD = "Sealed-002-passw0rd-new";
let logged: LoggedPostgres;
let config: Config;
const marker = `sealed-ac-002-marker-${globalThis.crypto.randomUUID()}`;

beforeAll(async () => {
  const suite = inject("apiConfig");
  logged = await startLoggedPostgres();
  const url = await logged.migratedDatabase("cyberguard");
  await logged.logEverything("cyberguard");
  config = { ...suite, API_PG_URL: url };
  const client = new pg.Client({ connectionString: url });
  await client.connect();
  try {
    await client.query("SELECT $1::text AS sealed_ac_002", [marker]);
  } finally {
    await client.end();
  }
}, 240_000);
afterAll(async () => {
  await logged?.stop();
});

async function post(
  app: FastifyInstance,
  url: string,
  payload: Record<string, unknown>,
  remoteAddress: string,
  session?: { token: string; csrf: string },
) {
  return app.inject({
    method: "POST",
    url,
    remoteAddress,
    payload,
    ...(session
      ? { cookies: { cgsess: session.token }, headers: { "x-csrf-token": session.csrf } }
      : {}),
  });
}

// The user's three codes, each used up once accepted (the replay check is one per user and
// code, services/api/src/auth/service.ts): the confirmation takes the current step's, the
// login the next step's, the password change the step before's. A step boundary between the
// first and the third makes the third the first's code, and the change is refused. So the
// three are taken in one step: with less than TOTP_MARGIN_MS of the current step left, the
// test waits for the next step to begin. The invitation takes a fourth, the confirmation's
// again, its use forgotten (freshCode).
const TOTP_STEP_MS = 30_000;
const TOTP_MARGIN_MS = 10_000;

async function inOneTotpStep(): Promise<void> {
  const left = TOTP_STEP_MS - (Date.now() % TOTP_STEP_MS);
  if (left < TOTP_MARGIN_MS) await new Promise((resolve) => setTimeout(resolve, left + 100));
}

test("sealed_ac_002: the server's log holds no passphrase, key or secret of the api", async () => {
  // Two starts: the forensic key and the command key made, then loaded.
  const first = await buildServices(config);
  await first.close();
  const services = await buildServices(config);
  const app = buildApp(services);
  await app.ready();
  const secrets: string[] = [];
  try {
    // The create-user command, then the TOTP confirmation of its factor.
    const created = await createUserFromCli(config, {
      email: "admin@sealed002.test",
      password: PASSWORD,
      role: "admin",
    });
    secrets.push(created.secret);
    await inOneTotpStep();
    const confirmed = await post(
      app,
      "/v1/auth/totp/confirm",
      { userId: created.userId, totp_code: currentTotp(created.secret) },
      "198.51.100.181",
    );
    expect(confirmed.statusCode, confirmed.body).toBe(200);

    // A login for that user, and one for an unknown address.
    const login = await post(
      app,
      "/v1/auth/login",
      { email: created.email, password: PASSWORD, totp_code: totpAt(created.secret, 1) },
      "198.51.100.182",
    );
    expect(login.statusCode, login.body).toBe(200);
    const session = {
      token: login.cookies.find((c) => c.name === "cgsess")?.value ?? "",
      csrf: (login.json() as { csrf_token: string }).csrf_token,
    };
    const unknown = await post(
      app,
      "/v1/auth/login",
      { email: "nobody@sealed002.test", password: PASSWORD, totp_code: "000000" },
      "198.51.100.183",
    );
    expect(unknown.statusCode).toBe(401);

    // An invitation, with the admin's own code (SPEC-037 §Operational §2), its TOTP request and
    // its completion.
    const invited = await post(
      app,
      "/v1/users",
      {
        email: "invited@sealed002.test",
        role: "analyst",
        totp_code: await freshCode(config, created.userId, created.secret),
      },
      "198.51.100.184",
      session,
    );
    expect(invited.statusCode, invited.body).toBe(201);
    const { invitation } = invited.json() as { invitation: { token: string } };
    const shown = await post(
      app,
      "/v1/invitations/totp",
      { token: invitation.token },
      "198.51.100.186",
    );
    expect(shown.statusCode, shown.body).toBe(200);
    const pendingSecret =
      new URL((shown.json() as { provisioning_uri: string }).provisioning_uri).searchParams.get(
        "secret",
      ) ?? "";
    secrets.push(pendingSecret);
    const pending = await services.pg.query<{ v: Buffer }>(
      "SELECT pending_totp_secret AS v FROM invitations WHERE pending_totp_secret IS NOT NULL",
    );
    expect(pending.rows).toHaveLength(1);
    expect(pending.rows[0]?.v[0]).toBe(0x01);
    const done = await post(
      app,
      "/v1/invitations/complete",
      { token: invitation.token, password: PASSWORD, totp_code: currentTotp(pendingSecret) },
      "198.51.100.186",
    );
    expect(done.statusCode, done.body).toBe(204);

    // A password change.
    const changed = await post(
      app,
      "/v1/auth/password",
      {
        currentPassword: PASSWORD,
        newPassword: NEW_PASSWORD,
        totp_code: totpAt(created.secret, -1),
      },
      "198.51.100.185",
      session,
    );
    expect(changed.statusCode, changed.body).toBe(200);

    // The server's log: the logging was on, and no passphrase reached it.
    const logs = await logged.logs();
    expect(logs).toContain(marker);
    expect(logs.includes(config.API_DB_ENC_PASSPHRASE)).toBe(false);
    expect(logs.includes(config.API_FORENSIC_PASSPHRASE)).toBe(false);

    // Each stored secret is a sealed value.
    const users = await services.pg.query<{ v: Buffer }>(
      "SELECT totp_secret AS v FROM users WHERE totp_secret IS NOT NULL",
    );
    expect(users.rows).toHaveLength(2);
    for (const row of users.rows) expect(row.v[0]).toBe(0x01);
    const key = await services.pg.query<{ v: Buffer }>("SELECT private_key AS v FROM forensic_key");
    const forensic = key.rows[0]?.v;
    expect(forensic?.[0]).toBe(0x01);
    const forensicB64 = forensic ? await openForensic(config, forensic) : null;
    expect(forensicB64).not.toBeNull();
    if (forensicB64) secrets.push(forensicB64);
    const commands = await services.pg.query<{ v: Buffer }>(
      "SELECT private_key AS v FROM command_key",
    );
    expect(commands.rows).toHaveLength(1);
    const command = openValue(await commandSealingKey(config), commands.rows[0]?.v as Buffer);
    expect(command.ok).toBe(true);
    if (command.ok) secrets.push(command.plaintext.toString("utf8"));

    // Nor did the derived keys, the signing keys' base64 or the TOTP secrets.
    const absent = [
      ...keyForms(await totpKey(config)),
      ...keyForms(await forensicSealingKey(config)),
      ...keyForms(await commandSealingKey(config)),
      ...secrets,
    ];
    expect(secrets).toHaveLength(4);
    for (const value of absent) expect(logs.includes(value), value.slice(0, 6)).toBe(false);
  } finally {
    await app.close();
    await services.close();
  }
});
