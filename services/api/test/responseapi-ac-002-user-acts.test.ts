import { createHash } from "node:crypto";
import type { FastifyInstance } from "fastify";
import { Redis } from "ioredis";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import { buildApp } from "../src/app.js";
import { createAuthService } from "../src/auth/service.js";
import type { Config } from "../src/config.js";
import { type Services, buildServices } from "../src/services.js";
import {
  DEFAULT_PASSWORD,
  KNOWN_TOTP_SECRET,
  buildTestApp,
  currentTotp,
  insertUserDirect,
  seedSession,
} from "./helpers/db.js";
import { type CapturedLog, captureLog, sealTotp } from "./helpers/sealed.js";
import { allowAudit, refuseAudit } from "./helpers/triage.js";

// responseapi_ac_002, its half on the acts on users — SPEC-037 §Operational §2: creating a user,
// inviting one, resetting one, changing a role and enabling a user each take a fresh code of the
// session's user. A wrong code, a used one and a secret that does not open answer `403
// totp_rejected`, change nothing and write one row of the act's own action, outcome `denied`; the
// sixth in 15 minutes answers `429`; the session stands. An accepted code is used up for the login
// and the password change too, and gives its slot back, as a store failure does. Disabling a user
// and withdrawing an invitation ask for none. (The orders' half: responseapi-ac-002-order-code.test.ts.)

const PREFIX = globalThis.crypto.randomUUID().slice(0, 8);
const ORG = `responseapi-002-${PREFIX}`;
const WRONG = "000000";
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

let config: Config;
let pool: pg.Pool;
let redis: Redis;
let app: FastifyInstance;
const closers: (() => Promise<void>)[] = [];

let n = 0;
/** A source address of the test's own. */
function address(): string {
  n += 1;
  return `198.19.${Math.floor(n / 250)}.${(n % 250) + 1}`;
}

interface Principal {
  userId: string;
  email: string;
  token: string;
}

/** A user of `orgId` with a confirmed factor, signed in. */
async function signedIn(
  role: "admin" | "analyst" = "admin",
  orgId: string = ORG,
): Promise<Principal> {
  n += 1;
  const email = `${role}-${n}-${PREFIX}@responseapi002.test`;
  const userId = await insertUserDirect(config, { email, role, orgId });
  const token = `tok-responseapi002-${n}-${PREFIX}`;
  await seedSession(config, { token, userId, role, orgId });
  return { userId, email, token };
}

/** A user the acts change, `role` and `status` as given. */
function target(role: "admin" | "analyst" | "viewer", status: "active" | "disabled" = "active") {
  n += 1;
  return insertUserDirect(config, {
    email: `target-${n}-${PREFIX}@responseapi002.test`,
    role,
    status,
    orgId: ORG,
  });
}

/** A user with no credentials and an open invitation. */
async function invited(): Promise<string> {
  n += 1;
  const userId = globalThis.crypto.randomUUID();
  await pool.query(
    `INSERT INTO users (user_id, org_id, email, password_hash, totp_secret, totp_enrolled, role)
     VALUES ($1, $2, $3, NULL, NULL, false, 'viewer')`,
    [userId, ORG, `invited-${n}-${PREFIX}@responseapi002.test`],
  );
  await pool.query(
    `INSERT INTO invitations (invitation_id, user_id, org_id, purpose, token_sha256, expires_at)
     VALUES (gen_random_uuid(), $1, $2, 'invite', $3, now() + interval '1 hour')`,
    [userId, ORG, createHash("sha256").update(userId).digest()],
  );
  return userId;
}

/** An act's request but its code, and the user it acts on, `null` for one that does not exist
 *  yet. */
interface Request {
  url: string;
  body: Record<string, unknown>;
  target: string | null;
}

interface Act {
  name: string;
  /** The act's own action in the audit log, `ok` or `denied`. */
  action: string;
  /** What a right code answers. */
  status: number;
  prepare: () => Promise<Request>;
}

const ACTS: Act[] = [
  {
    name: "creating a user",
    action: "user.create",
    status: 201,
    prepare: async () => {
      n += 1;
      return {
        url: "/v1/users",
        body: { email: `new-${n}-${PREFIX}@responseapi002.test`, role: "analyst" },
        target: null,
      };
    },
  },
  {
    name: "inviting a user",
    action: "invitation.issue",
    status: 201,
    prepare: async () => {
      const id = await invited();
      return { url: `/v1/users/${id}/invitation`, body: {}, target: id };
    },
  },
  {
    name: "resetting a user",
    action: "user.reset",
    status: 201,
    prepare: async () => {
      const id = await target("analyst");
      return { url: `/v1/users/${id}/reset`, body: {}, target: id };
    },
  },
  {
    name: "giving a role",
    action: "role.change",
    status: 200,
    prepare: async () => {
      const id = await target("viewer");
      return { url: `/v1/users/${id}/role`, body: { role: "analyst" }, target: id };
    },
  },
  {
    name: "taking a role away",
    action: "role.change",
    status: 200,
    prepare: async () => {
      const id = await target("analyst");
      return { url: `/v1/users/${id}/role`, body: { role: "viewer" }, target: id };
    },
  },
  {
    name: "enabling a user",
    action: "user.enable",
    status: 200,
    prepare: async () => {
      const id = await target("analyst", "disabled");
      return { url: `/v1/users/${id}/status`, body: { status: "active" }, target: id };
    },
  },
];

function post(
  who: { token: string },
  url: string,
  payload: Record<string, unknown>,
  opts: { app?: FastifyInstance; ip?: string; csrf?: string } = {},
) {
  return (opts.app ?? app).inject({
    method: "POST",
    url,
    cookies: { cgsess: who.token },
    headers: { "x-csrf-token": opts.csrf ?? `csrf-${who.token}` },
    remoteAddress: opts.ip ?? address(),
    payload,
  });
}

/** The org's users and invitations, whole: what an act could have changed. */
async function snapshot(): Promise<string> {
  const users = await pool.query("SELECT * FROM users WHERE org_id = $1 ORDER BY user_id", [ORG]);
  const invitations = await pool.query(
    "SELECT * FROM invitations WHERE org_id = $1 ORDER BY invitation_id",
    [ORG],
  );
  return JSON.stringify([users.rows, invitations.rows]);
}

interface Row {
  action: string;
  outcome: string;
  org_id: string;
  target_id: string | null;
  source_ip: string | null;
  correlation_id: string | null;
  detail: Record<string, string> | null;
}

/** The audit rows whose acting user is `userId`, in order. */
async function rowsOf(userId: string): Promise<Row[]> {
  const r = await pool.query<Row>(
    `SELECT action, outcome, org_id, target_id, host(source_ip) AS source_ip,
            correlation_id::text, detail
       FROM audit_log WHERE user_id = $1 ORDER BY id`,
    [userId],
  );
  return r.rows;
}

/** The user's refused codes in the window. */
async function refusals(userId: string): Promise<number> {
  return Number((await redis.get(`rl:order:${userId}`)) ?? 0);
}

async function isUsed(userId: string, code: string): Promise<boolean> {
  return (await redis.exists(`totp:replay:${userId}:${code}`)) === 1;
}

async function sessionStatus(who: Principal): Promise<number> {
  const res = await app.inject({
    method: "GET",
    url: "/v1/auth/session",
    cookies: { cgsess: who.token },
  });
  return res.statusCode;
}

/** An app of the test's own whose auth service reads through `stores`. */
async function appWith(
  stores: (services: Services) => { pg?: pg.Pool; redis?: Redis; log?: CapturedLog },
): Promise<FastifyInstance> {
  const services = await buildServices(config);
  const own = stores(services);
  const auth = createAuthService(
    own.pg ?? services.pg,
    own.redis ?? services.redis,
    config,
    own.log,
  );
  const built = buildApp({ ...services, auth });
  await built.ready();
  closers.push(async () => {
    await built.close();
    await services.close();
  });
  return built;
}

beforeAll(async () => {
  config = inject("apiConfig");
  pool = new pg.Pool({ connectionString: config.API_PG_URL });
  redis = new Redis(config.API_REDIS_URL);
  const apph = await buildTestApp(config);
  app = apph.app;
  closers.push(apph.close);
});
afterAll(async () => {
  for (const close of closers) await close();
  await redis?.quit();
  await pool?.end();
});

describe.each(ACTS)("responseapi_ac_002 — $name", ({ action, status, prepare }) => {
  test("with no code, or one that is not six digits, is a 400 that counts and writes nothing", async () => {
    const admin = await signedIn();
    const act = await prepare();
    const before = await snapshot();
    const bodies: Record<string, unknown>[] = [
      act.body,
      ...["12345", "1234567", "12345a", " 123456", "", 123456, null].map((totp_code) => ({
        ...act.body,
        totp_code,
      })),
    ];
    for (const body of bodies) {
      const res = await post(admin, act.url, body);
      expect(res.statusCode, JSON.stringify(body)).toBe(400);
      expect(res.json()).toEqual({ error: "bad_request" });
      expect(res.headers["cache-control"]).toBe("no-store");
    }
    expect(await snapshot()).toBe(before);
    expect(await rowsOf(admin.userId)).toEqual([]);
    expect(await refusals(admin.userId)).toBe(0);
  });

  test("a wrong code is 403 totp_rejected: nothing changed, one denied row of the act's own, the session standing", async () => {
    const admin = await signedIn();
    const act = await prepare();
    const before = await snapshot();
    const ip = address();
    const res = await post(admin, act.url, { ...act.body, totp_code: WRONG }, { ip });
    expect(res.statusCode, res.body).toBe(403);
    expect(res.json()).toEqual({ error: "totp_rejected" });
    expect(res.headers["cache-control"]).toBe("no-store");
    expect(res.headers["set-cookie"]).toBeUndefined();
    expect(await snapshot()).toBe(before);
    // Its own action alone: no access.denied row, which a refused role or CSRF token writes.
    expect(await rowsOf(admin.userId)).toEqual([
      {
        action,
        outcome: "denied",
        org_id: ORG,
        target_id: act.target,
        source_ip: ip,
        correlation_id: expect.stringMatching(UUID),
        detail: null,
      },
    ]);
    expect(await refusals(admin.userId)).toBe(1);
    expect(await sessionStatus(admin)).toBe(200);
  });

  test("a right code acts, is used up and gives its slot back; the same code again is refused", async () => {
    const admin = await signedIn();
    const act = await prepare();
    const code = currentTotp();
    // One wrong code before it, which its success does not forget.
    await post(admin, act.url, { ...act.body, totp_code: WRONG });
    const res = await post(admin, act.url, { ...act.body, totp_code: code });
    expect(res.statusCode, res.body).toBe(status);
    const done = (await rowsOf(admin.userId)).filter((r) => r.outcome === "ok");
    const id = act.target ?? (res.json() as { user_id: string }).user_id;
    expect(done.filter((r) => r.action === action).map((r) => r.target_id)).toEqual([id]);
    expect(await refusals(admin.userId)).toBe(1);
    expect(await isUsed(admin.userId, code)).toBe(true);

    const next = await prepare();
    const before = await snapshot();
    const again = await post(admin, next.url, { ...next.body, totp_code: code });
    expect(again.statusCode, again.body).toBe(403);
    expect(again.json()).toEqual({ error: "totp_rejected" });
    expect(await snapshot()).toBe(before);
    const last = (await rowsOf(admin.userId)).at(-1);
    expect([last?.action, last?.outcome, last?.target_id]).toEqual([action, "denied", next.target]);
    expect(await refusals(admin.userId)).toBe(2);
    expect(await sessionStatus(admin)).toBe(200);
  });

  test("a body its schema refuses spends no code: the code then acts", async () => {
    const admin = await signedIn();
    const act = await prepare();
    const code = currentTotp();
    const refused = await post(admin, act.url, { ...act.body, totp_code: code, x: 1 });
    expect(refused.statusCode).toBe(400);
    expect(await isUsed(admin.userId, code)).toBe(false);
    const res = await post(admin, act.url, { ...act.body, totp_code: code });
    expect(res.statusCode, res.body).toBe(status);
  });

  test("a role or a CSRF token that is refused comes first, and spends no code", async () => {
    const analyst = await signedIn("analyst");
    const admin = await signedIn();
    const act = await prepare();
    const code = currentTotp();
    const before = await snapshot();
    const byRole = await post(analyst, act.url, { ...act.body, totp_code: code });
    const byCsrf = await post(
      admin,
      act.url,
      { ...act.body, totp_code: code },
      { csrf: "another" },
    );
    for (const [who, res, reason] of [
      [analyst, byRole, "role"],
      [admin, byCsrf, "csrf"],
    ] as const) {
      expect(res.statusCode, reason).toBe(403);
      expect(res.json()).toEqual({ error: "forbidden" });
      const rows = await rowsOf(who.userId);
      expect(rows.map((r) => [r.action, r.outcome, r.detail?.reason])).toEqual([
        ["access.denied", "denied", reason],
      ]);
      expect(await isUsed(who.userId, code)).toBe(false);
      expect(await refusals(who.userId)).toBe(0);
    }
    expect(await snapshot()).toBe(before);
    // The control's other half: the admin's session with its token and the same code acts.
    const res = await post(admin, act.url, { ...act.body, totp_code: code });
    expect(res.statusCode, res.body).toBe(status);
  });
});

describe("responseapi_ac_002 — five refused codes in 15 minutes", () => {
  test("whatever the acts, the sixth answers 429 with a right code, writes no row and spends no code", async () => {
    const admin = await signedIn();
    for (const [i, { prepare }] of ACTS.slice(0, 5).entries()) {
      const act = await prepare();
      const res = await post(admin, act.url, { ...act.body, totp_code: WRONG });
      expect(res.statusCode, `refusal ${i + 1}`).toBe(403);
    }
    expect(await rowsOf(admin.userId)).toHaveLength(5);
    const code = currentTotp();
    for (const { name, prepare } of ACTS) {
      const act = await prepare();
      const before = await snapshot();
      const sixth = await post(admin, act.url, { ...act.body, totp_code: code });
      expect(sixth.statusCode, name).toBe(429);
      expect(sixth.json()).toEqual({ error: "rate_limited" });
      expect(sixth.headers["cache-control"]).toBe("no-store");
      expect(await snapshot(), name).toBe(before);
    }
    expect(await rowsOf(admin.userId)).toHaveLength(5);
    expect(await isUsed(admin.userId, code)).toBe(false);
    expect(await sessionStatus(admin)).toBe(200);
    // The window is the login's, 15 minutes, and a 429 does not count.
    expect(await refusals(admin.userId)).toBe(5);
    const left = await redis.ttl(`rl:order:${admin.userId}`);
    expect(left).toBeGreaterThan(14 * 60);
    expect(left).toBeLessThanOrEqual(15 * 60);

    // The counter is that user's: another admin of the org acts.
    const other = await signedIn();
    const act = await (ACTS[0] as Act).prepare();
    const res = await post(other, act.url, { ...act.body, totp_code: currentTotp() });
    expect(res.statusCode, res.body).toBe(201);
  });

  test("eight at once get five 403 and three 429", async () => {
    const admin = await signedIn();
    const act = await (ACTS[0] as Act).prepare();
    const answers = await Promise.all(
      Array.from({ length: 8 }, () => post(admin, act.url, { ...act.body, totp_code: WRONG })),
    );
    const statuses = answers.map((r) => r.statusCode).sort();
    expect(statuses).toEqual([403, 403, 403, 403, 403, 429, 429, 429]);
  });

  test("the counter is the acts' own: neither the password change's failures nor its slots are in it", async () => {
    const admin = await signedIn();
    const change = (currentPassword: string, totp_code: string) =>
      post(admin, "/v1/auth/password", {
        currentPassword,
        newPassword: "a brand new password 1",
        totp_code,
      });
    for (let i = 0; i < 5; i += 1) {
      expect((await change(DEFAULT_PASSWORD, WRONG)).statusCode).toBe(401);
    }
    expect((await change(DEFAULT_PASSWORD, WRONG)).statusCode).toBe(429);
    expect(await refusals(admin.userId)).toBe(0);
    const act = await (ACTS[0] as Act).prepare();
    for (let i = 0; i < 5; i += 1) {
      expect(
        (await post(admin, act.url, { ...act.body, totp_code: WRONG })).statusCode,
        `refusal ${i + 1}`,
      ).toBe(403);
    }
    expect(await redis.get(`rl:pw:${admin.userId}`)).toBe("5");
  });
});

describe("responseapi_ac_002 — one code, one use", () => {
  function login(email: string, code: string, password = DEFAULT_PASSWORD) {
    return app.inject({
      method: "POST",
      url: "/v1/auth/login",
      remoteAddress: address(),
      payload: { email, password, totp_code: code },
    });
  }

  // The login works in the org `default` (SPEC-008 Amendment 2026-10-15 item 5).
  test("a code an act used opens no session, and one a login used does no act", async () => {
    const first = await signedIn("admin", "default");
    const act = await (ACTS[0] as Act).prepare();
    const code = currentTotp();
    const done = await post(first, act.url, { ...act.body, totp_code: code });
    expect(done.statusCode, done.body).toBe(201);
    expect((await login(first.email, code)).statusCode).toBe(401);

    const second = await signedIn("admin", "default");
    const signed = currentTotp();
    expect((await login(second.email, signed)).statusCode).toBe(200);
    const next = await (ACTS[0] as Act).prepare();
    const refused = await post(second, next.url, { ...next.body, totp_code: signed });
    expect(refused.statusCode).toBe(403);
    expect(refused.json()).toEqual({ error: "totp_rejected" });
  });

  test("a code an act used changes no password, and one a password change used does no act", async () => {
    const admin = await signedIn();
    const act = await (ACTS[0] as Act).prepare();
    const code = currentTotp();
    const change = (totp_code: string) =>
      post(admin, "/v1/auth/password", {
        currentPassword: DEFAULT_PASSWORD,
        newPassword: "a brand new password 1",
        totp_code,
      });
    expect((await post(admin, act.url, { ...act.body, totp_code: code })).statusCode).toBe(201);
    const refused = await change(code);
    expect(refused.statusCode).toBe(401);
    expect(refused.json()).toEqual({ error: "unauthorized" });

    const other = await signedIn();
    const spent = currentTotp();
    const changed = await post(other, "/v1/auth/password", {
      currentPassword: DEFAULT_PASSWORD,
      newPassword: "a brand new password 1",
      totp_code: spent,
    });
    expect(changed.statusCode).toBe(200);
    // The change ended its sessions: another one of the same user.
    await seedSession(config, {
      token: `${other.token}-2`,
      userId: other.userId,
      role: "admin",
      orgId: ORG,
    });
    const next = await (ACTS[0] as Act).prepare();
    const act2 = await post({ token: `${other.token}-2` }, next.url, {
      ...next.body,
      totp_code: spent,
    });
    expect(act2.statusCode).toBe(403);
    expect(act2.json()).toEqual({ error: "totp_rejected" });
  });

  test("two acts at once with one code: one acts, the other is refused", async () => {
    const admin = await signedIn();
    const code = currentTotp();
    const acts = [await (ACTS[0] as Act).prepare(), await (ACTS[0] as Act).prepare()];
    const answers = await Promise.all(
      acts.map((act) => post(admin, act.url, { ...act.body, totp_code: code })),
    );
    expect(answers.map((r) => r.statusCode).sort()).toEqual([201, 403]);
    expect(await refusals(admin.userId)).toBe(1);
  });
});

describe("responseapi_ac_002 — before the act's own checks", () => {
  test("a wrong code is refused whether or not its user exists; a right one then meets the act's checks", async () => {
    const admin = await signedIn();
    const unknown = globalThis.crypto.randomUUID();
    const url = `/v1/users/${unknown}/reset`;
    expect((await post(admin, url, { totp_code: WRONG })).statusCode).toBe(403);
    expect((await rowsOf(admin.userId)).map((r) => [r.action, r.target_id])).toEqual([
      ["user.reset", unknown],
    ]);
    expect((await post(admin, url, { totp_code: currentTotp() })).statusCode).toBe(404);
  });

  test("an :id that is not canonical is a 404 before the code, which it does not spend", async () => {
    const admin = await signedIn();
    const id = await target("viewer");
    const code = currentTotp();
    const res = await post(admin, `/v1/users/{${id}}/reset`, { totp_code: code });
    expect(res.statusCode).toBe(404);
    expect(await isUsed(admin.userId, code)).toBe(false);
    const reset = await post(admin, `/v1/users/${id}/reset`, { totp_code: code });
    expect(reset.statusCode, reset.body).toBe(201);
  });
});

describe("responseapi_ac_002 — disabling and withdrawing ask for no code", () => {
  test("both act without one, after five refused codes too", async () => {
    const admin = await signedIn();
    const act = await (ACTS[0] as Act).prepare();
    for (let i = 0; i < 5; i += 1) {
      const res = await post(admin, act.url, { ...act.body, totp_code: WRONG });
      expect(res.statusCode, `refusal ${i + 1}`).toBe(403);
    }
    const disabled = await target("analyst");
    const off = await post(admin, `/v1/users/${disabled}/status`, { status: "disabled" });
    expect(off.statusCode, off.body).toBe(200);
    const withdrawn = await post(admin, `/v1/users/${await invited()}/invitation/withdraw`, {});
    expect(withdrawn.statusCode, withdrawn.body).toBe(204);
  });

  // Strict, as every body of SPEC-008's and SPEC-026's routes: a field the act does not take.
  test("either with a code is a 400, and changes nothing", async () => {
    const admin = await signedIn();
    const id = await invited();
    const code = currentTotp();
    const before = await snapshot();
    for (const [route, body] of [
      ["status", { status: "disabled", totp_code: code }],
      ["invitation/withdraw", { totp_code: code }],
    ] as const) {
      const res = await post(admin, `/v1/users/${id}/${route}`, body);
      expect(res.statusCode, route).toBe(400);
    }
    expect(await snapshot()).toBe(before);
    expect(await isUsed(admin.userId, code)).toBe(false);
  });
});

describe("responseapi_ac_002 — a secret that does not open", () => {
  test("is a wrong code, logged with the user and the act, never the value", async () => {
    const log = captureLog();
    const logged = await appWith(() => ({ log }));
    const admin = await signedIn();
    // Sealed for another user, as a value copied from that user's row is.
    const foreign = await sealTotp(config, KNOWN_TOTP_SECRET, globalThis.crypto.randomUUID());
    await pool.query("UPDATE users SET totp_secret = $2 WHERE user_id = $1", [
      admin.userId,
      foreign,
    ]);
    const act = await (ACTS[0] as Act).prepare();
    const res = await post(
      admin,
      act.url,
      { ...act.body, totp_code: currentTotp() },
      { app: logged },
    );
    expect(res.statusCode).toBe(403);
    expect(res.json()).toEqual({ error: "totp_rejected" });
    expect((await rowsOf(admin.userId)).map((r) => [r.action, r.outcome])).toEqual([
      ["user.create", "denied"],
    ]);
    expect(await refusals(admin.userId)).toBe(1);
    const lines = log.lines.filter((l) => l.obj.user_id === admin.userId);
    expect(lines.map((l) => l.obj)).toEqual([
      {
        event: "totp_secret_not_opened",
        user_id: admin.userId,
        reason: "the tag does not verify",
        route: "user.create",
      },
    ]);
  });

  test("and is the password change's wrong code as before: its own 401, row, counter and log line", async () => {
    const log = captureLog();
    const logged = await appWith(() => ({ log }));
    const admin = await signedIn();
    const foreign = await sealTotp(config, KNOWN_TOTP_SECRET, globalThis.crypto.randomUUID());
    await pool.query("UPDATE users SET totp_secret = $2 WHERE user_id = $1", [
      admin.userId,
      foreign,
    ]);
    const res = await post(
      admin,
      "/v1/auth/password",
      {
        currentPassword: DEFAULT_PASSWORD,
        newPassword: "a brand new password 1",
        totp_code: currentTotp(),
      },
      { app: logged },
    );
    expect(res.statusCode).toBe(401);
    expect(res.json()).toEqual({ error: "unauthorized" });
    expect((await rowsOf(admin.userId)).map((r) => [r.action, r.outcome, r.target_id])).toEqual([
      ["user.password.change", "denied", null],
    ]);
    expect(await redis.get(`rl:pw:${admin.userId}`)).toBe("1");
    expect(await refusals(admin.userId)).toBe(0);
    const lines = log.lines.filter((l) => l.obj.user_id === admin.userId);
    expect(lines.map((l) => [l.obj.reason, l.obj.route])).toEqual([
      ["the tag does not verify", "password change"],
    ]);
  });

  test("nor does a session whose user is disabled act, whatever the act", async () => {
    // A disable whose sessions Redis could not delete (SPEC-008 Amendment 2026-10-15 item 9).
    for (const { name, action, prepare } of ACTS) {
      const admin = await signedIn();
      await pool.query("UPDATE users SET status = 'disabled' WHERE user_id = $1", [admin.userId]);
      const act = await prepare();
      const before = await snapshot();
      const code = currentTotp();
      const res = await post(admin, act.url, { ...act.body, totp_code: code });
      expect(res.statusCode, name).toBe(403);
      expect(res.json(), name).toEqual({ error: "totp_rejected" });
      expect(await snapshot(), name).toBe(before);
      expect((await rowsOf(admin.userId)).map((r) => [r.action, r.outcome])).toEqual([
        [action, "denied"],
      ]);
      expect(await isUsed(admin.userId, code), name).toBe(false);
      // Refused as a wrong code is: the slot is kept.
      expect(await refusals(admin.userId), name).toBe(1);
    }
  });

  test("nor does one whose user has a secret and no confirmed factor", async () => {
    const admin = await signedIn();
    // What `create-user` writes before the factor's confirmation: a secret, not yet enrolled.
    await pool.query("UPDATE users SET totp_enrolled = false WHERE user_id = $1", [admin.userId]);
    const act = await (ACTS[0] as Act).prepare();
    const code = currentTotp();
    const res = await post(admin, act.url, { ...act.body, totp_code: code });
    expect(res.statusCode).toBe(403);
    expect(res.json()).toEqual({ error: "totp_rejected" });
    expect(await isUsed(admin.userId, code)).toBe(false);
    expect(await refusals(admin.userId)).toBe(1);
  });

  test("a change to the role a user already has asks for a code too", async () => {
    const admin = await signedIn();
    const act = await (ACTS.find((a) => a.action === "role.change") as Act).prepare();
    const target = act.target as string;
    const { rows } = await pool.query<{ role: string }>(
      "SELECT role FROM users WHERE user_id = $1",
      [target],
    );
    const same = { role: rows[0]?.role };
    expect((await post(admin, act.url, same)).statusCode).toBe(400);
    const res = await post(admin, act.url, { ...same, totp_code: WRONG });
    expect(res.statusCode).toBe(403);
    expect(res.json()).toEqual({ error: "totp_rejected" });
  });

  test("nor does a session whose user has no secret left act", async () => {
    const admin = await signedIn();
    // A reset whose sessions Redis could not delete (SPEC-008 Amendment 2026-10-15 item 9).
    await pool.query(
      "UPDATE users SET password_hash = NULL, totp_secret = NULL, totp_enrolled = false WHERE user_id = $1",
      [admin.userId],
    );
    const act = await (ACTS[0] as Act).prepare();
    const res = await post(admin, act.url, { ...act.body, totp_code: currentTotp() });
    expect(res.statusCode).toBe(403);
    expect(res.json()).toEqual({ error: "totp_rejected" });
  });
});

describe("responseapi_ac_002 — a store that fails", () => {
  /** An admin with two refusals behind it, so that a slot given back shows. */
  async function twiceRefused(): Promise<Principal> {
    const admin = await signedIn();
    await redis.set(`rl:order:${admin.userId}`, "2", "EX", 900);
    return admin;
  }

  test("Postgres refusing the secret's read is a 503 that gives the slot back and spends no code", async () => {
    const refusing = await appWith((services) => ({
      pg: new Proxy(services.pg, {
        get(store, prop, receiver) {
          if (prop !== "query") return Reflect.get(store, prop, receiver);
          return (text: unknown, ...rest: unknown[]) =>
            typeof text === "string" &&
            text.trimStart().startsWith("SELECT") &&
            text.includes("totp_secret")
              ? Promise.reject(new Error("the statement is refused"))
              : (store.query as (...a: unknown[]) => unknown).call(store, text, ...rest);
        },
      }),
    }));
    const admin = await twiceRefused();
    const act = await (ACTS[0] as Act).prepare();
    const code = currentTotp();
    const res = await post(admin, act.url, { ...act.body, totp_code: code }, { app: refusing });
    expect(res.statusCode, res.body).toBe(503);
    expect(res.json()).toEqual({ error: "unavailable" });
    expect(await refusals(admin.userId)).toBe(2);
    expect(await isUsed(admin.userId, code)).toBe(false);
    expect(await rowsOf(admin.userId)).toEqual([]);
    // The same code acts once the store answers.
    const later = await post(admin, act.url, { ...act.body, totp_code: code });
    expect(later.statusCode, later.body).toBe(201);
  });

  test("Redis refusing the code's marker is a 503 that gives the slot back and does no act", async () => {
    const refusing = await appWith((services) => ({
      redis: new Proxy(services.redis, {
        get(store, prop, receiver) {
          if (prop !== "set") return Reflect.get(store, prop, receiver);
          return (key: string, ...rest: unknown[]) =>
            key.startsWith("totp:replay:")
              ? Promise.reject(new Error("the write is refused"))
              : (store.set as (...a: unknown[]) => unknown).call(store, key, ...rest);
        },
      }),
    }));
    const admin = await twiceRefused();
    const act = await (ACTS[0] as Act).prepare();
    const before = await snapshot();
    const res = await post(
      admin,
      act.url,
      { ...act.body, totp_code: currentTotp() },
      { app: refusing },
    );
    expect(res.statusCode, res.body).toBe(503);
    expect(await refusals(admin.userId)).toBe(2);
    expect(await snapshot()).toBe(before);
  });

  test("an act that fails after its code gives the slot back; a refusal that cannot be recorded keeps it", async () => {
    const admin = await twiceRefused();
    const act = await (ACTS[0] as Act).prepare();
    const before = await snapshot();
    await refuseAudit(pool, { userId: admin.userId });
    try {
      const failed = await post(admin, act.url, { ...act.body, totp_code: currentTotp() });
      expect(failed.statusCode, failed.body).toBe(503);
      expect(await refusals(admin.userId)).toBe(2);
      const refused = await post(admin, act.url, { ...act.body, totp_code: WRONG });
      expect(refused.statusCode, refused.body).toBe(503);
      expect(await refusals(admin.userId)).toBe(3);
    } finally {
      await allowAudit(pool, { userId: admin.userId });
    }
    expect(await snapshot()).toBe(before);
  });
});
