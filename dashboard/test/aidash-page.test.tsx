import "@testing-library/jest-dom/vitest";
import { createHash } from "node:crypto";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { RequestCookies } from "next/dist/server/web/spec-extension/cookies";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import AgentPage from "../app/agents/[id]/page";
import AiPage from "../app/ai/page";
import AuditPage from "../app/audit/page";
import { AI_FORM_VERSION, type AiState } from "../src/lib/api/ai";
import { AGENT, aiOf, aiOff, posted, session } from "./helpers/ai";
import { type Answer, answerByPath } from "./helpers/api-routes";
import { agentOf } from "./helpers/response";

// aidash_page — SPEC-039 §Operational §5 to §7 and §11: the page *AI*, its state in words, the
// admin's form with all it must name, the way to turn it off, the price and the spending; a
// computer's warning; and the audit log's words for the AI's acts.

const router = vi.hoisted(() => ({ push: vi.fn(), refresh: vi.fn() }));
const jar = vi.hoisted(() => ({ header: "" }));
vi.mock("next/headers", () => ({
  cookies: async () => new RequestCookies(new Headers({ cookie: jar.header })),
  headers: async () => new Headers(),
}));
vi.mock("next/navigation", () => ({
  useRouter: () => router,
  redirect: (to: string) => {
    throw new Error(`redirect ${to}`);
  },
  notFound: () => {
    throw new Error("not found");
  },
}));

const fetchMock = vi.fn(async (_url: URL | string, _init?: RequestInit) => new Response(null));

beforeEach(() => {
  fetchMock.mockReset();
  router.push.mockReset();
  router.refresh.mockReset();
  vi.stubGlobal("fetch", fetchMock);
  jar.header = "__Host-cgsess=tok-ai; __Host-cgcsrf=csrf-ai";
});
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

async function page(role: string, state: AiState | Answer, more: Record<string, Answer> = {}) {
  answerByPath(fetchMock, {
    "/v1/auth/session": session(role),
    "/v1/ai": Array.isArray(state)
      ? state
      : [200, role === "admin" ? state : { ...state, admin: null }],
    ...more,
  });
  render(await AiPage());
}

describe("aidash_page — the state", () => {
  test.each([
    ["working", {}, "The AI works"],
    ["vendor_silent", {}, "The vendor has not answered since 2027-01-20T09:00:05.000Z"],
    [
      "key_refused",
      {},
      "The key is refused, or the account has no credit, since 2027-01-20T09:00:05.000Z",
    ],
    ["not_found", {}, "The address or the model does not exist, since 2027-01-20T09:00:05.000Z"],
    ["stores_silent", {}, "The AI has not read since 2027-01-26T10:00:05.000Z"],
    ["versions_differ", {}, "The two parts of the AI are of different versions"],
    [
      "no_sender",
      { state_since: null, on: false, admin: null, passed: false },
      "The AI is not installed",
    ],
    // The reader is there and says since when the other part does not answer it.
    [
      "no_sender",
      {},
      "The part of the AI that sends has not answered since 2027-01-20T09:00:05.000Z",
    ],
  ])("aidash_page (the state): %s is said in words, %#", async (state, over, words) => {
    await page("analyst", aiOf({ state, ...over }));
    expect(screen.getByRole("region", { name: "State" })).toHaveTextContent(words);
  });

  test("aidash_page (no reader yet): an admin's page stands with nothing but nulls", async () => {
    await page(
      "admin",
      aiOf({
        passed: null,
        evaluation: null,
        on: false,
        switched: null,
        state: "no_sender",
        state_since: null,
        last_answer_at: null,
        read_at: null,
        model_is_the_evaluated: null,
        waiting: null,
        not_rated: null,
        admin: {
          address: null,
          model: null,
          data_version: null,
          form_version: 1,
          price: null,
          spending: null,
          amount_passed: null,
        },
      }),
    );
    expect(screen.getByRole("region", { name: "Switch" })).toHaveTextContent(
      /nothing to turn on yet/,
    );
    expect(screen.queryByRole("form", { name: "Turn the triage on" })).toBeNull();
  });

  test("aidash_page (the counts): what waits, and the events not rated by reason, the most first", async () => {
    await page("analyst", aiOf({ waiting: 12, not_rated: { cut: 3, unavailable: 40 } }));
    const counts = screen.getByRole("region", { name: "Not rated in the last 7 days" });
    const rows = within(counts).getAllByRole("listitem");
    expect(rows[0]).toHaveTextContent(/40.*no command line/);
    expect(rows[1]).toHaveTextContent(/3.*may be cut/);
    // The api counts events, of which several can wait for one text.
    expect(screen.getByRole("region", { name: "State" })).toHaveTextContent(
      "12 events wait to be rated",
    );
  });

  test("aidash_page (the counts): their window is the one that the api says", async () => {
    await page("analyst", aiOf({ days: 3, not_rated: { cut: 3 } }));
    expect(screen.getByRole("region", { name: "Not rated in the last 3 days" })).toHaveTextContent(
      /3.*may be cut/,
    );
  });

  test("aidash_page (the counts): with none, the page speaks of the events that the AI read and not of all", async () => {
    await page("analyst", aiOff({ waiting: 1, not_rated: {} }));
    expect(screen.getByRole("region", { name: "Not rated in the last 7 days" })).toHaveTextContent(
      /None of the events that the AI read/,
    );
    expect(screen.getByRole("region", { name: "State" })).toHaveTextContent(
      "1 event waits to be rated",
    );
  });

  test("aidash_page (the model changed): the page says since when", async () => {
    await page("analyst", aiOf({ model_changed_since: "2027-01-25T03:00:00.000Z" }));
    expect(document.body).toHaveTextContent(
      /the model has changed since 2027-01-25T03:00:00\.000Z/i,
    );
  });

  test("aidash_page (confirm again): the page says that it is off until an admin confirms, and gives no other way back", async () => {
    await page("analyst", aiOf({ on: false, confirm_again: true }));
    expect(document.body).toHaveTextContent(/It is off until an admin confirms it again\./);
  });

  test("aidash_page (who turned it): an analyst's answer names nobody, and the page says when", async () => {
    const at = "2027-01-20T09:00:00.000Z";
    await page("analyst", aiOf({ switched: { on: true, at, by: null } }));
    expect(screen.getByRole("region", { name: "State" })).toHaveTextContent(
      `The triage is on for this org, turned on at ${at}.`,
    );
  });

  test.each([
    ["the schema is missing", [503, { error: "ai_unavailable" }] as Answer],
    ["the api fails", [500, { error: "internal" }] as Answer],
  ])("aidash_page (unavailable): %s, and the page says so", async (_name, answer) => {
    await page("admin", answer);
    expect(document.body).toHaveTextContent(/could not be read/i);
    expect(document.body).toHaveTextContent(/nothing else/i);
    expect(screen.queryByRole("form")).toBeNull();
  });
});

/** The form's text of version 1, by whose the address is. */
const FORM_DIGESTS = { ovhcloud: "6f89f479af4c4eac", another: "5f8d694b91109081" };

describe("aidash_page — turning it on", () => {
  const form = () => screen.getByRole("form", { name: "Turn the triage on" });
  const send = async (code = "123456") => {
    fireEvent.change(within(form()).getByLabelText("Authenticator code"), {
      target: { value: code },
    });
    await act(async () => {
      fireEvent.submit(form());
    });
  };

  test("aidash_page (the form): it names the recipient, what leaves with an example, the terms, the spending and the use it may not have", async () => {
    await page("admin", aiOff());
    const f = form();
    expect(f).toHaveTextContent("https://clef.endpoints.kepler.ai.cloud.ovh.net/v1/rate");
    expect(f).toHaveTextContent("clef-flash-1");
    // What leaves, in SPEC-038's words, with the invented example.
    expect(f).toHaveTextContent(/words of a public list/);
    expect(f).toHaveTextContent(/placeholders/);
    expect(f).toHaveTextContent(/short numbers/);
    expect(f).toHaveTextContent("computer: <host-1>");
    expect(f).toHaveTextContent(/invented/);
    // OVHcloud's terms, and that its account has no ceiling either.
    expect(f).toHaveTextContent(/European Union/);
    expect(f).toHaveTextContent(/no storage/);
    expect(f).toHaveTextContent(/no ceiling/);
    expect(f).toHaveTextContent(/OVHcloud's account has none/);
    expect(f).toHaveTextContent(/judges acts and not people/);
    expect(f).toHaveTextContent(/may not be used to evaluate workers/);
  });

  test.each([
    "https://ai.example.test/v1/rate",
    "https://vps-1234.vps.ovh.net/v1/rate",
    // A server of a customer's own, which OVHcloud runs for them.
    "https://0a1b2c3d.app.gra.ai.cloud.ovh.net/v1/rate",
    "https://clef.endpoints.kepler.ai.cloud.ovh.net.example.test/v1/rate",
  ])(
    "aidash_page (another recipient): of %s the form says that CyberGuard has not read its terms",
    async (address) => {
      const state = aiOff();
      await page("admin", {
        ...state,
        admin: { ...(state.admin as NonNullable<typeof state.admin>), address },
      });
      expect(form()).toHaveTextContent(/CyberGuard has not read this recipient's terms/);
      expect(form()).not.toHaveTextContent(/no storage/);
    },
  );

  test("aidash_page (what is sent): the address, the model and the two versions that the form shows, the browser's time zone and the code", async () => {
    vi.spyOn(Intl.DateTimeFormat.prototype, "resolvedOptions").mockReturnValue({
      timeZone: "America/Bogota",
    } as Intl.ResolvedDateTimeFormatOptions);
    await page("admin", aiOff(), {
      "/api/ai/switch": [200, { on: true, at: "2027-01-26T10:00:00.000Z" }],
    });
    expect(within(form()).getByLabelText("Time zone")).toHaveValue("America/Bogota");
    await send();
    expect(posted(fetchMock, "/api/ai/switch")).toEqual([
      {
        on: true,
        address: "https://clef.endpoints.kepler.ai.cloud.ovh.net/v1/rate",
        model: "clef-flash-1",
        data_version: 1,
        form_version: 1,
        time_zone: "America/Bogota",
        totp_code: "123456",
      },
    ]);
    expect(router.refresh).toHaveBeenCalledTimes(1);
  });

  test.each<[string, Answer, RegExp, boolean]>([
    ["changed", [409, { error: "changed" }], /changed since this page was read/, true],
    ["not passed", [409, { error: "not_passed" }], /has not passed its evaluation/, true],
    ["no sender", [409, { error: "no_sender" }], /do not answer now/, true],
    ["a wrong code", [403, { error: "totp_rejected" }], /code was not accepted/, false],
    ["too many codes", [429, { error: "rate_limited" }], /Too many codes/, false],
    ["not confirmed", [503, { error: "ai_unavailable" }], /did not confirm/, true],
  ])(
    "aidash_page (refused): %s is read out, and the code is cleared",
    async (_n, answer, words, reload) => {
      await page("admin", aiOff(), { "/api/ai/switch": answer });
      await send();
      expect(within(form()).getByRole("alert")).toHaveTextContent(words);
      expect(within(form()).getByLabelText("Authenticator code")).toHaveValue("");
      expect(router.refresh).toHaveBeenCalledTimes(reload ? 1 : 0);
    },
  );

  test("aidash_page (another form): when the api's text is of another version, the page offers none", async () => {
    const state = aiOff();
    await page("admin", {
      ...state,
      admin: { ...(state.admin as NonNullable<typeof state.admin>), form_version: 2 },
    });
    expect(screen.queryByRole("form", { name: "Turn the triage on" })).toBeNull();
    expect(document.body).toHaveTextContent(/of another version/);
  });

  test("aidash_page (the sender does not answer): nothing can be turned on, and the page says where to look", async () => {
    await page("admin", aiOff({ state: "no_sender" }));
    expect(screen.queryByRole("form", { name: "Turn the triage on" })).toBeNull();
    const area = screen.getByRole("region", { name: "Switch" });
    expect(area).toHaveTextContent(/does not answer/);
    expect(area).toHaveTextContent(/log/);
    expect(area).not.toHaveTextContent(/the key first/);
  });

  test("aidash_page (the reader has stopped): nothing can be turned on until it reads again", async () => {
    await page("admin", aiOff({ state: "stores_silent" }));
    expect(screen.queryByRole("form", { name: "Turn the triage on" })).toBeNull();
    const area = screen.getByRole("region", { name: "Switch" });
    expect(area).toHaveTextContent(/not read .* nothing can be turned on now/);
  });

  test("aidash_page (on): an admin reads who receives the texts, and an analyst does not", async () => {
    await page("admin", aiOf());
    const area = screen.getByRole("region", { name: "Switch" });
    expect(area).toHaveTextContent("https://clef.endpoints.kepler.ai.cloud.ovh.net/v1/rate");
    expect(area).toHaveTextContent("clef-flash-1");
    cleanup();
    await page("analyst", aiOf());
    expect(document.body).not.toHaveTextContent("ovh.net");
  });

  // What an admin accepts is recorded by its version (§Operational §6), so another text needs
  // another. When this fails for a text that you meant to change: raise `AI_FORM_VERSION` in
  // src/lib/api/ai.ts and `FORM_VERSION` in services/api/src/ai/params.ts, and write the new pair.
  test.each([
    ["OVHcloud's address", "https://clef.endpoints.kepler.ai.cloud.ovh.net/v1/rate", "ovhcloud"],
    ["another address", "https://ai.example.test/v1/rate", "another"],
  ] as const)(
    "aidash_page (the form's version): the text shown for %s is the one of this version",
    async (_name, address, which) => {
      const state = aiOff();
      await page("admin", {
        ...state,
        admin: { ...(state.admin as NonNullable<typeof state.admin>), address },
      });
      // The time zones are the browser's and no text of ours.
      const said = form().cloneNode(true) as HTMLElement;
      for (const select of said.querySelectorAll("select")) select.remove();
      const digest = createHash("sha256")
        .update(said.textContent ?? "")
        .digest("hex")
        .slice(0, 16);
      expect({ version: AI_FORM_VERSION, digest }).toEqual({
        version: 1,
        digest: FORM_DIGESTS[which],
      });
    },
  );

  test("aidash_page (off): one press turns it off, with no code", async () => {
    await page("admin", aiOf(), {
      "/api/ai/switch": [200, { on: false, at: "2027-01-26T10:00:00.000Z" }],
    });
    expect(screen.queryByLabelText("Authenticator code")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Turn the triage off" }));
    await waitFor(() => expect(router.refresh).toHaveBeenCalledTimes(1));
    expect(posted(fetchMock, "/api/ai/switch")).toEqual([{ on: false }]);
    expect(
      within(screen.getByRole("region", { name: "Switch" })).getByRole("status"),
    ).toHaveTextContent(/off/);
  });

  test("aidash_page (off, refused): the page says that it may still be on", async () => {
    await page("admin", aiOf(), { "/api/ai/switch": [503, { error: "ai_unavailable" }] });
    fireEvent.click(screen.getByRole("button", { name: "Turn the triage off" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/may still be on/);
  });
});

describe("aidash_page — the price and the spending", () => {
  const spent = (cost: string | null, estimated = 0) => {
    const state = aiOf();
    const admin = state.admin as NonNullable<typeof state.admin>;
    const spending = admin.spending as NonNullable<typeof admin.spending>;
    return aiOf({
      admin: {
        ...admin,
        price:
          cost === null
            ? null
            : {
                input_per_million: "0.040000",
                output_per_million: "0.000000",
                currency: "USD",
                notice_amount: "50.00",
                at: "2027-01-20T09:10:00.000Z",
              },
        spending: {
          today: { ...spending.today, cost, estimated },
          month: { ...spending.month, cost: cost === null ? null : "0.01", estimated },
        },
      },
    });
  };

  test("aidash_page (the spending): the tokens and the cost of today and of the month", async () => {
    await page("admin", spent("0.00"));
    const [, today, month] = within(screen.getByRole("region", { name: "Spending" })).getAllByRole(
      "row",
    );
    expect(today).toHaveTextContent(/Today.*10.*4,000.*90.*0\.00 USD/);
    expect(month).toHaveTextContent(/This month.*310.*124,000.*2,800.*0\.01 USD/);
  });

  test("aidash_page (no price): tokens alone, and why", async () => {
    await page("admin", spent(null));
    const spending = screen.getByRole("region", { name: "Spending" });
    expect(spending).toHaveTextContent("4,000");
    expect(spending).not.toHaveTextContent(/USD|EUR/);
    expect(spending).toHaveTextContent(/no price/i);
  });

  test.each([
    ["passed", "50.01", true, true],
    ["passed by less than a cent, as the api says", "50.00", true, true],
    ["reached and not passed", "50.00", false, false],
    ["with nothing to pass", "50.01", null, false],
  ])(
    "aidash_page (the amount of the month): %s, and the page says it as the email does",
    async (_name, cost, amount_passed, says) => {
      const state = spent("0.00");
      const admin = state.admin as NonNullable<typeof state.admin>;
      const spending = admin.spending as NonNullable<typeof admin.spending>;
      await page("admin", {
        ...state,
        admin: {
          ...admin,
          spending: { ...spending, month: { ...spending.month, cost } },
          amount_passed,
        },
      });
      const area = screen.getByRole("region", { name: "Spending" });
      const words = /passed the amount of 50\.00 USD.*Nothing stops/;
      if (says) expect(area).toHaveTextContent(words);
      else expect(area).not.toHaveTextContent(/passed the amount/);
    },
  );

  test("aidash_page (estimated): the page says how many texts are", async () => {
    await page("admin", spent("0.00", 4));
    expect(screen.getByRole("region", { name: "Spending" })).toHaveTextContent(/4.*estimated/);
  });

  const price = () => screen.getByRole("form", { name: "Price" });
  const write = (label: string, value: string) =>
    fireEvent.change(within(price()).getByLabelText(label), { target: { value } });

  test("aidash_page (the price): it is sent as decimal text, a comma read as a point, with no amount when none is given", async () => {
    await page("admin", aiOf(), {
      "/api/ai/price": [
        200,
        {
          input_per_million: "0.040000",
          output_per_million: "0.000000",
          currency: "EUR",
          notice_amount: null,
          at: "2027-01-26T10:00:00.000Z",
        },
      ],
    });
    write("A million tokens in", "0,04");
    write("A million tokens out", "0");
    write("Currency", "EUR");
    await act(async () => {
      fireEvent.submit(price());
    });
    expect(posted(fetchMock, "/api/ai/price")).toEqual([
      { input_per_million: "0.04", output_per_million: "0", currency: "EUR", notice_amount: null },
    ]);
    expect(router.refresh).toHaveBeenCalledTimes(1);
    expect(within(price()).getByRole("status")).toHaveTextContent(/written/i);
  });

  test("aidash_page (a price that is none): it is read out and not sent", async () => {
    await page("admin", aiOf());
    write("A million tokens in", "four");
    write("A million tokens out", "0");
    await act(async () => {
      fireEvent.submit(price());
    });
    expect(within(price()).getByRole("alert")).toHaveTextContent(/number/);
    expect(posted(fetchMock, "/api/ai/price")).toEqual([]);
  });
});

describe("aidash_page — a computer's warning", () => {
  const agentPage = async (answer: Answer) => {
    answerByPath(fetchMock, {
      "/v1/auth/session": session("analyst"),
      [`/v1/agents/${AGENT}`]: [200, agentOf({ agent_id: AGENT })],
      "/v1/response/orders": [200, { items: [], next_cursor: null }],
      [`/api/ai/agents/${AGENT}`]: answer,
    });
    render(
      await AgentPage({
        params: Promise.resolve({ id: AGENT }),
        searchParams: Promise.resolve({}),
      }),
    );
  };

  test("aidash_page (a computer): its events not rated in 7 days warn, by reason, and an old agent is named", async () => {
    await agentPage([200, { days: 7, total: 43, not_rated: { cut: 3, unavailable: 40 } }]);
    const warning = await screen.findByTestId("agent-not-rated");
    expect(warning).toHaveTextContent(/43 events.*last 7 days/);
    const [first, second] = within(warning).getAllByRole("listitem");
    expect(first).toHaveTextContent(/40.*no command line/);
    expect(second).toHaveTextContent(/3.*cut/);
    expect(warning).toHaveTextContent(/agent is an old one/);
  });

  test("aidash_page (a computer): a few unavailable do not say that the agent is old", async () => {
    await agentPage([200, { days: 7, total: 41, not_rated: { cut: 40, unavailable: 1 } }]);
    expect(await screen.findByTestId("agent-not-rated")).not.toHaveTextContent(/old one/);
  });

  test.each<[string, Answer]>([
    ["none", [200, { days: 7, total: 0, not_rated: {} }]],
    ["the schema is missing", [503, { error: "ai_unavailable" }]],
    ["another body", [200, { total: "43" }]],
  ])(
    "aidash_page (a computer): %s, and the page has no warning and is whole",
    async (_n, answer) => {
      await agentPage(answer);
      await act(() => new Promise((r) => setTimeout(r, 30)));
      expect(screen.queryByTestId("agent-not-rated")).toBeNull();
      expect(screen.getByRole("region", { name: "Host" })).toBeInTheDocument();
    },
  );
});

describe("aidash_page — the audit log", () => {
  test.each([
    // Of the act and not of its end: a refused code is a row of `ai.switch.on` too, denied.
    ["ai.switch.on", /Turning the AI triage on/],
    ["ai.switch.off", /Turning the AI triage off/],
    ["ai.price.set", /Writing the AI's price/],
    ["ai.copy.request", /Asking for a copy of what was sent to the AI/],
    ["ai.copy.read", /Reading a copy of what was sent to the AI/],
  ])("aidash_page (the audit log): %s is said in words beside its code", async (action, words) => {
    answerByPath(fetchMock, {
      "/v1/auth/session": session("admin"),
      "/v1/audit-log": [
        200,
        {
          items: [
            {
              id: "1",
              occurred_at: "2027-01-26T10:00:00.000Z",
              user_id: null,
              user_email: "ana@ai.test",
              action,
              target_id: null,
              outcome: "ok",
              source_ip: null,
              correlation_id: null,
              detail: null,
            },
          ],
          next_cursor: null,
        },
      ],
    });
    render(await AuditPage({ searchParams: Promise.resolve({}) }));
    const row = within(screen.getByTestId("audit-log-table")).getAllByRole("row")[1];
    expect(row).toHaveTextContent(action);
    expect(row).toHaveTextContent(words);
  });
});
