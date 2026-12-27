// @vitest-environment node
import type { AddressInfo } from "node:net";
import { renderToStaticMarkup } from "react-dom/server";
import { afterAll, beforeAll, beforeEach, describe, expect, test, vi } from "vitest";
import { GET as readCounts } from "../app/api/ai/agents/[id]/route";
import { GET as readCopy } from "../app/api/ai/copies/[id]/route";
import { POST as askCopy } from "../app/api/ai/copies/route";
import { POST as askMarks } from "../app/api/ai/marks/route";
import { POST as writePrice } from "../app/api/ai/price/route";
import { POST as turn } from "../app/api/ai/switch/route";
import { AiView } from "../src/components/ai-page";
import {
  AI_FORM_VERSION,
  type AiAdmin,
  type AiCopy,
  type AiMark,
  type AiPrice,
  type AiState,
  type EventRef,
  alertMark,
  getAi,
  markKey,
  markRequests,
} from "../src/lib/api/ai";
import { getAlerts } from "../src/lib/api/alerts";
import { apiBaseUrl, httpApiClient } from "../src/lib/api/client";
import { FIGURES, READY, aiOf, notRated, rated, waiting } from "./helpers/ai";

// triage_ac_013, triage_ac_014, triage_ac_016 and triage_ac_020, the join of their two halves
// (SPEC-039 §Operational §10 and §11): the api's seven routes asked through the dashboard's own
// handlers and reads, over HTTP on the loopback, as they ask it in the product. What the other tests
// of the pages answer by hand (test/helpers/ai.ts) is held here to what the api answers: the same
// members, each of the same kind. The rows of the AI's reader are seeded.

vi.mock("next/navigation", () => ({ useRouter: () => ({ push: vi.fn(), refresh: vi.fn() }) }));

const ORIGIN = "https://soc.example";
const loadApi = (specifier: string) => import(specifier);

type Role = "admin" | "analyst" | "viewer";
interface Who {
  userId: string;
  email: string;
  token: string;
}

let stop: (() => Promise<void>) | undefined;
let close: (() => Promise<void>) | undefined;
// The api's own fixtures, whose types are another package's.
// biome-ignore lint/suspicious/noExplicitAny: loaded by name, as the other tests against the api do.
let seeds: any;
// biome-ignore lint/suspicious/noExplicitAny: as above.
let pg: any;
let newUser: (org: string, role: Role) => Promise<Who>;
let newAgent: (org: string) => Promise<string>;
let newAlert: (a: Record<string, unknown>) => Promise<void>;
let codeOf: (who: Who) => Promise<string>;

let orgs = 0;
let org = "";
let agent = "";
let who: Record<Role, Who>;

beforeAll(async () => {
  const { startBackends } = await loadApi("@cyberguard/api/test/helpers/backends.js");
  const { buildServices } = await loadApi("@cyberguard/api/src/services.js");
  const { buildApp } = await loadApi("@cyberguard/api/src/app.js");
  const db = await loadApi("@cyberguard/api/test/helpers/db.js");
  const response = await loadApi("@cyberguard/api/test/helpers/response.js");
  const schema = await loadApi("@cyberguard/api/test/helpers/read-schema.js");
  seeds = await loadApi("@cyberguard/api/test/helpers/ai.js");

  const backends = await startBackends();
  stop = backends.stop;
  const services = await buildServices(backends.config);
  const app = buildApp(services);
  await app.listen({ host: "127.0.0.1", port: 0 });
  close = async () => {
    await app.close();
    await services.close();
  };
  vi.stubEnv("API_BASE_URL", `http://127.0.0.1:${(app.server.address() as AddressInfo).port}`);
  pg = services.pg;
  newUser = (orgId, role) => response.signedIn(backends.config, orgId, role);
  newAgent = (orgId) => response.seedAgent(pg, { orgId });
  newAlert = (a) => schema.insertAlertRow(backends.config, { orgId: org, agentId: agent, ...a });
  codeOf = (user) => db.freshCode(backends.config, user.userId);
});
beforeEach(async () => {
  orgs += 1;
  org = `triage-014-api-${orgs}`;
  who = {
    admin: await newUser(org, "admin"),
    analyst: await newUser(org, "analyst"),
    viewer: await newUser(org, "viewer"),
  };
  agent = await newAgent(org);
  await seeds.seedInstallation(pg);
  await seeds.seedFunction(pg);
});
afterAll(async () => {
  vi.unstubAllEnvs();
  await close?.();
  await stop?.();
});

/** A request of `role`'s browser to one of the dashboard's handlers. */
function browser(role: Role, path: string, body?: unknown): Request {
  const { token } = who[role];
  return new Request(`${ORIGIN}${path}`, {
    method: body === undefined ? "GET" : "POST",
    headers: {
      origin: ORIGIN,
      host: "soc.example",
      "sec-fetch-site": "same-origin",
      cookie: `__Host-cgsess=${token}; __Host-cgcsrf=csrf-${token}`,
      ...(body === undefined ? {} : { "content-type": "application/json" }),
    },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
}

/** A handler's answer, its status first. */
const answer = async (res: Response): Promise<[number, unknown]> => {
  expect(res.headers.get("cache-control")).toBe("no-store");
  return [res.status, await res.json()];
};
const byId = (id: string) => ({ params: Promise.resolve({ id }) });

/** `GET /v1/ai` as the page reads it on the server. */
const readAi = (role: Role) => getAi(httpApiClient(apiBaseUrl()), `cgsess=${who[role].token}`);
async function state(role: Role): Promise<AiState> {
  const read = await readAi(role);
  if (!read.ok) throw new Error(read.reason);
  return read.data;
}
const adminOf = (ai: AiState) => ai.admin as AiAdmin;

/** The page's words as the server sends them: what is inside a line stays together. */
const page = (ai: AiState) =>
  renderToStaticMarkup(<AiView ai={ai} />)
    .replace(/<\/?(?:span|time|strong)\b[^>]*>/g, "")
    .replace(/<[^>]+>/g, " ")
    .replace(/&#x27;/g, "'")
    .replace(/\s+/g, " ");

/** The marks of `events`, as a page's browser asks for them. */
async function marksOf(role: Role, events: EventRef[]): Promise<AiMark[]> {
  const [pairs, ...more] = markRequests(events);
  expect(more).toEqual([]);
  const [status, body] = await answer(await askMarks(browser(role, "/api/ai/marks", { pairs })));
  expect(status, JSON.stringify(body)).toBe(200);
  return (body as { marks: AiMark[] }).marks;
}

/** What a value is made of: its members, and of what kind each is. */
function shape(value: unknown): unknown {
  if (value === null) return null;
  if (Array.isArray(value)) return value.map(shape);
  if (typeof value !== "object") return typeof value;
  return Object.fromEntries(
    Object.entries(value)
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([key, member]) => [key, shape(member)]),
  );
}

const text = (t: Record<string, unknown> = {}): Promise<{ eventId: string; textId: string }> =>
  seeds.seedText(pg, { orgId: org, agentId: agent, ...t });
const mark = (m: Record<string, unknown> = {}): Promise<string> =>
  seeds.seedMark(pg, { orgId: org, agentId: agent, ...m });
const ref = (event_id: string, agent_id = agent): EventRef => ({ agent_id, event_id });

describe("triage_ac_014 — the page AI against the api", () => {
  test("triage_ac_014 (the page, joined): what the api answers an admin and an analyst has the members that the page reads, and the page says it", async () => {
    const { address, model, data_version } = seeds.RECIPIENT;
    await answer(
      await turn(
        browser("admin", "/api/ai/switch", {
          on: true,
          address,
          model,
          data_version,
          form_version: AI_FORM_VERSION,
          time_zone: "Europe/Madrid",
          totp_code: await codeOf(who.admin),
        }),
      ),
    );
    await answer(
      await writePrice(
        browser("admin", "/api/ai/price", {
          input_per_million: "0.04",
          output_per_million: "0",
          currency: "USD",
          notice_amount: "0.10",
        }),
      ),
    );
    await seeds.seedUsage(pg, org, "(now() AT TIME ZONE 'UTC')::date", {
      texts: 310,
      input: 5_000_000,
      output: 2_800,
      estimated: 4,
    });
    await mark({ reason: "unavailable" });
    await text({ state: "waiting" });

    const ai = await state("admin");
    const price: AiPrice = {
      input_per_million: "0.040000",
      output_per_million: "0.000000",
      currency: "USD",
      notice_amount: "0.10",
      at: "2027-01-20T09:10:00.000Z",
    };
    const spent = { ...(adminOf(aiOf()).spending as NonNullable<AiAdmin["spending"]>) };
    const byHand = aiOf({
      not_rated: { unavailable: 1 },
      admin: {
        ...adminOf(aiOf()),
        price,
        spending: {
          today: { ...spent.today, cost: "0.20" },
          month: { ...spent.month, cost: "0.20" },
        },
        amount_passed: true,
      },
    });
    expect(shape(ai)).toEqual(shape(byHand));
    expect(adminOf(ai).form_version).toBe(AI_FORM_VERSION);
    expect(ai.evaluation?.figures).toEqual(FIGURES);

    const said = page(ai);
    for (const words of [
      "The AI works.",
      `turned on at ${ai.switched?.at} by ${who.admin.email}`,
      "1 event waits to be rated",
      "Not rated in the last 7 days",
      "The agent sent no command line for this process",
      "38 of 40 (95%)",
      address,
      model,
      "5,000,000",
      "0.20 USD",
      "This month has passed the amount of 0.10 USD",
      "The tokens of 4 of this month's texts are estimated",
    ]) {
      expect(said).toContain(words);
    }

    const theirs = await state("analyst");
    const nobody = { on: true, at: "2027-01-20T09:00:00.000Z", by: null };
    expect(shape(theirs)).toEqual(shape({ ...byHand, switched: nobody, admin: null }));
    expect(page(theirs)).not.toContain(address);
    expect(page(theirs)).toContain(`turned on at ${theirs.switched?.at}.`);
    expect(page(theirs)).not.toContain(who.admin.email);
    expect(await readAi("viewer")).toEqual({ ok: false, reason: "forbidden" });
  });

  test("triage_ac_014 (no reader yet, joined): the page stands with what the api answers before any reader has run", async () => {
    await pg.query("DELETE FROM ai.functions");
    for (const role of ["admin", "analyst"] as const) {
      expect(page(await state(role))).toContain("The AI is not installed");
    }
    expect(page(await state("admin"))).toContain("There is nothing to turn on yet");
  });

  test("triage_ac_023 (the key removed, joined): the page says the day, and not that the triage is on", async () => {
    await seeds.seedSwitch(pg, org, who.admin.userId);
    expect(page(await state("admin"))).toContain("The triage is on for this org");
    await seeds.seedFunction(pg, { read_at: "now() - interval '10 minutes'" });
    await seeds.seedInstallation(pg, "now() - interval '5 minutes'");
    const ai = await state("admin");
    const said = page(ai);
    expect(said).toContain("The AI's key was removed");
    expect(said).toContain(ai.removal?.deleted_on);
    expect(said).toContain("The AI is not installed");
    expect(said).toContain("It does not run now");
    expect(said).not.toContain("The triage is on");
  });

  test("triage_ac_020 (not passed, joined): the api refuses the switch by its code, the page says its sentence, and off is taken", async () => {
    await seeds.seedSwitch(pg, org, who.admin.userId);
    await seeds.seedFunction(pg, { passed: false, state: "not_passed" });
    const ai = await state("admin");
    expect(page(ai)).toContain("This version's AI has not passed its evaluation");
    const { address, model, data_version } = adminOf(ai);
    const on = { on: true, address, model, data_version, form_version: AI_FORM_VERSION };
    const refused = await turn(
      browser("admin", "/api/ai/switch", {
        ...on,
        time_zone: "UTC",
        totp_code: await codeOf(who.admin),
      }),
    );
    expect(await answer(refused)).toEqual([409, { error: "not_passed" }]);
    const off = await answer(await turn(browser("admin", "/api/ai/switch", { on: false })));
    expect(off).toEqual([200, { on: false, at: expect.any(String) }]);
  });

  test("triage_ac_005 (the form, joined): what the page read turns it on; another model, a used code and another role are the api's refusals", async () => {
    const { address, model, data_version } = adminOf(await state("admin"));
    const code = await codeOf(who.admin);
    const form = {
      on: true,
      address,
      model,
      data_version,
      form_version: AI_FORM_VERSION,
      time_zone: "America/Bogota",
    };
    const send = async (role: Role, body: Record<string, unknown>) =>
      answer(await turn(browser(role, "/api/ai/switch", body)));
    expect(await send("analyst", { ...form, totp_code: code })).toEqual([
      403,
      { error: "forbidden" },
    ]);
    expect(await send("admin", { ...form, model: "another", totp_code: code })).toEqual([
      409,
      { error: "changed" },
    ]);
    expect(await send("admin", { ...form, totp_code: code })).toEqual([
      403,
      { error: "totp_rejected" },
    ]);
    // A change ended the confirmation of before: the page asks again, though the three are the same.
    await seeds.seedSwitch(pg, org, who.admin.userId);
    await seeds.endConfirmation(pg, org);
    const ended = await state("analyst");
    expect(ended).toMatchObject({ on: false, confirm_again: true });
    expect(page(ended)).toContain("It is off until an admin confirms it again.");
    const again = await codeOf(who.admin);
    expect(await send("admin", { ...form, totp_code: again })).toEqual([
      200,
      { on: true, at: expect.any(String) },
    ]);
    expect((await state("analyst")).on).toBe(true);
  });

  test("triage_ac_016 (the price, joined): the answer has the members that the page shows, with an amount and with none", async () => {
    for (const notice_amount of ["50", null]) {
      const [status, body] = await answer(
        await writePrice(
          browser("admin", "/api/ai/price", {
            input_per_million: "0.04",
            output_per_million: "0",
            currency: "EUR",
            notice_amount,
          }),
        ),
      );
      expect(status, JSON.stringify(body)).toBe(200);
      expect(body).toEqual(adminOf(await state("admin")).price);
    }
  });
});

describe("triage_ac_013 — the marks against the api", () => {
  test("triage_ac_013 (the marks, joined): each kind of mark has the members that the pages read, for every role", async () => {
    const high = await text({ rating: "high", probability: 0.8749, leading: "takes_secrets" });
    const waits = await text({ state: "waiting" });
    const cut = await mark({ reason: "cut" });
    const events = [high.eventId, waits.eventId, cut, globalThis.crypto.randomUUID()].map((id) =>
      ref(id),
    );
    for (const role of ["viewer", "analyst", "admin"] as const) {
      const marks = await marksOf(role, events);
      expect(marks.map(shape)).toEqual(
        [rated(1, "high", 0.87), waiting(2), notRated(3, "cut")].map(shape),
      );
      expect(marks.map((m) => [m.event_id, m.state, m.rating, m.reason])).toEqual([
        [high.eventId, "rated", "high", null],
        [waits.eventId, "waiting", null, null],
        [cut, "not_rated", null, "cut"],
      ]);
    }
  });

  test("triage_ac_013 (100 events, joined): the most that a page asks at once is answered", async () => {
    const t = await text({ rating: "medium" });
    const others = Array.from({ length: 99 }, () => ref(globalThis.crypto.randomUUID()));
    const marks = await marksOf("viewer", [...others, ref(t.eventId)]);
    expect(marks.map((m) => m.rating)).toEqual(["medium"]);
  });

  test("triage_ac_013 (the alerts' list, joined): each alert's mark comes from the events that its item names", async () => {
    const low = [await text({ rating: "low" }), await text({ rating: "low" })];
    const high = await text({ rating: "high", probability: 0.9 });
    const unread = globalThis.crypto.randomUUID();
    const alerts = {
      low: { sourceEvents: low.map((t) => t.eventId) },
      high: { sourceEvents: [unread, high.eventId] },
      none: { sourceEvents: [(low[0] as { eventId: string }).eventId, unread] },
      silent: { sourceEvents: [], ruleId: "cg.agent_silent" },
    };
    const names: Record<string, string> = {};
    for (const [name, a] of Object.entries(alerts)) {
      const alertId = globalThis.crypto.randomUUID();
      names[alertId] = name;
      await newAlert({ alertId, ...a });
    }
    const read = await getAlerts(httpApiClient(apiBaseUrl()), `cgsess=${who.viewer.token}`);
    if (!read.ok) throw new Error(read.reason);
    const events = (a: { agent_id: string; source_events: string[] }) =>
      a.source_events.map((id) => ref(id, a.agent_id));
    const marks = await marksOf("viewer", read.data.items.flatMap(events));
    const byKey = new Map(marks.map((m) => [markKey(m), m]));
    expect(
      Object.fromEntries(
        read.data.items.map((a) => [
          names[a.alert_id],
          alertMark(events(a), byKey)?.rating ?? null,
        ]),
      ),
    ).toEqual({ low: "low", high: "high", none: null, silent: null });
  });
});

describe("triage_ac_014 — a copy and a computer's counts against the api", () => {
  test("triage_ac_014 (the copy, joined): it is asked for, waited for and read with the members that the page shows, by who asked alone", async () => {
    const t = await text({ rating: "high" });
    const [status, body] = await answer(
      await askCopy(browser("analyst", "/api/ai/copies", ref(t.eventId))),
    );
    expect(status, JSON.stringify(body)).toBe(202);
    const id = (body as { request_id: string }).request_id;
    const read = async (role: Role) =>
      answer(await readCopy(browser(role, `/api/ai/copies/${id}`), byId(id)));
    expect(await read("analyst")).toEqual([200, { state: "waiting" }]);

    await seeds.seedCopy(pg, {
      requestId: id,
      orgId: org,
      namedText: "user: <b>ana</b>",
      from: { agentId: agent, eventId: t.eventId, computer: "PC-1", time: "2026-12-20T10:00:00Z" },
    });
    const [, copy] = await read("analyst");
    expect(shape(copy)).toEqual(shape(READY));
    expect((copy as Extract<AiCopy, { state: "ready" }>).named_text).toBe("user: <b>ana</b>");
    expect(await read("admin")).toEqual([404, { error: "not_found" }]);
    expect(await read("viewer")).toEqual([403, { error: "forbidden" }]);
  });

  test("triage_ac_014 (the 31st of an hour, joined): the reader's refusal reaches the page by its reason", async () => {
    const [, body] = await answer(
      await askCopy(browser("admin", "/api/ai/copies", ref(await mark()))),
    );
    const id = (body as { request_id: string }).request_id;
    await seeds.seedCopy(pg, { requestId: id, orgId: org, reason: "too_many" });
    const res = await readCopy(browser("admin", `/api/ai/copies/${id}`), byId(id));
    expect(await answer(res)).toEqual([200, { state: "refused", reason: "too_many" }]);
  });

  test("triage_ac_014 (a computer, joined): its events not rated, by reason; a viewer is refused and another org's is not found", async () => {
    await mark({ reason: "unavailable" });
    await mark({ reason: "cut" });
    await text({ state: "not_rated", reason: "no_room" });
    const counts = async (role: Role, id = agent) =>
      answer(await readCounts(browser(role, `/api/ai/agents/${id}`), byId(id)));
    expect(await counts("analyst")).toEqual([
      200,
      { days: 7, total: 3, not_rated: { cut: 1, no_room: 1, unavailable: 1 } },
    ]);
    expect(await counts("viewer")).toEqual([403, { error: "forbidden" }]);
    const theirs = await newAgent(`${org}-other`);
    expect(await counts("admin", theirs)).toEqual([404, { error: "not_found" }]);
  });
});

describe("triage_ac_013 — the schema ai missing", () => {
  test("triage_ac_013 (no schema, joined): the page reads that the AI is unavailable, the browser gets the api's code, and the alerts are listed", async () => {
    await newAlert({ alertId: globalThis.crypto.randomUUID() });
    await seeds.withoutAiSchema(pg, async () => {
      expect(await readAi("admin")).toEqual({ ok: false, reason: "unavailable" });
      const pairs = [markKey(ref(globalThis.crypto.randomUUID()))];
      for (const res of [
        await askMarks(browser("viewer", "/api/ai/marks", { pairs })),
        await readCounts(browser("analyst", `/api/ai/agents/${agent}`), byId(agent)),
        await turn(browser("admin", "/api/ai/switch", { on: false })),
      ]) {
        expect(await answer(res)).toEqual([503, { error: "ai_unavailable" }]);
      }
      const read = await getAlerts(httpApiClient(apiBaseUrl()), `cgsess=${who.viewer.token}`);
      expect(read.ok && read.data.items).toHaveLength(1);
    });
  });
});
