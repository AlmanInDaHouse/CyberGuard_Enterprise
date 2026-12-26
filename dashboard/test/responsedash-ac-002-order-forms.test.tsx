import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { RequestCookies } from "next/dist/server/web/spec-extension/cookies";
import type { ReactElement } from "react";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import AgentPage from "../app/agents/[id]/page";
import AgentsPage from "../app/agents/page";
import { AgentsTable } from "../src/components/agents-table";
import { HostOrders } from "../src/components/host-orders";
import type { AgentItem } from "../src/lib/api/agents";
import type { HostItem } from "../src/lib/api/response";
import { answerByPath } from "./helpers/api-routes";
import { agentOf, orderOf } from "./helpers/response";

// responsedash_ac_002 (the forms), its half on the hosts' orders — SPEC-037 §Operational §10: the
// forms of an isolation and of a release have the reason, the authenticator's code and, in plain
// words, what will happen, with the warning for a host last seen more than 2 minutes before the
// page read it; a selection of three hosts sends three ids; each refusal is shown by its host. (The
// acts on users are responsedash-ac-002-user-acts', and the end of a process responsedash-ac-003's.)

const router = vi.hoisted(() => ({ push: vi.fn(), refresh: vi.fn() }));
vi.mock("next/navigation", () => ({ useRouter: () => router }));
vi.mock("next/headers", () => ({
  cookies: async () => new RequestCookies(new Headers({ cookie: "__Host-cgsess=tok-rd2" })),
}));

const id = (n: number) => `aaaaaaaa-1111-4111-8111-${String(n).padStart(12, "0")}`;
/** When the page read the hosts, and hosts seen just before it. */
const READ_AT = "2026-12-25T10:00:30.000Z";
const HOSTS: AgentItem[] = [1, 2, 3, 4].map((n) =>
  agentOf({ agent_id: id(n), hostname: `WS-${n}` }),
);

const fetchMock = vi.fn(async (_url: URL | string, _init?: RequestInit) => new Response(null));
const setItem = vi.spyOn(Storage.prototype, "setItem");

function answer(status: number, body?: unknown) {
  fetchMock.mockResolvedValueOnce(
    new Response(body === undefined ? null : JSON.stringify(body), { status }),
  );
}

/** Every request the page sent: its URL and its body. */
const sent = () =>
  fetchMock.mock.calls.map(([url, init]) => ({
    url: String(url),
    body: JSON.parse(String(init?.body)),
  }));

const text = (el: Element) => (el.textContent ?? "").replace(/\s+/g, " ");

const ordered = (n: number): HostItem => ({
  agent_id: id(n),
  order: orderOf({ agent_id: id(n), hostname: `WS-${n}` }),
  refused: null,
});
const refused = (n: number, code: string): HostItem => ({
  agent_id: id(n),
  order: null,
  refused: code,
});

beforeEach(() => {
  fetchMock.mockReset();
  router.push.mockReset();
  router.refresh.mockReset();
  setItem.mockClear();
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

/** The form an order opened, and what is typed in it. */
function formOf(name: string) {
  const form = () => within(screen.getByRole("form", { name }));
  return {
    element: () => screen.getByRole("form", { name }),
    form,
    reason: () => form().getByLabelText("Reason"),
    code: () => form().getByLabelText("Authenticator code"),
    give(confirm: string, reason = "files encrypted, INC-4411", code = "123456") {
      fireEvent.change(this.reason(), { target: { value: reason } });
      fireEvent.change(this.code(), { target: { value: code } });
      fireEvent.click(form().getByRole("button", { name: confirm }));
    },
  };
}

function openOne(action: "Isolate" | "Release", host: AgentItem = HOSTS[0] as AgentItem) {
  render(<HostOrders hosts={[host]} readAt={READ_AT} />);
  fireEvent.click(screen.getByRole("button", { name: action }));
  return formOf(`${action} ${host.hostname}`);
}

describe("responsedash_ac_002 — the form of an isolation", () => {
  test("says all that will happen, in plain words, before anything is sent", () => {
    const { element } = openOne("Isolate");
    const says = text(element());
    // The host keeps only its connection to CyberGuard, and what is open is lost.
    expect(says).toMatch(/keeps only its connection to CyberGuard/);
    expect(says).toMatch(/open over the network is lost/);
    // What it does to the machines behind the host, and those it may not cut, to turn off by hand.
    expect(says).toMatch(/Its Hyper-V virtual machines lose the network too\./);
    expect(says).toMatch(
      /Turn off by hand what may keep it: a machine bridged to the network and the machines of other products\./,
    );
    expect(says).not.toMatch(/mirrored/);
    // What turning WSL off takes from the host's users, and from whoever investigates it.
    expect(says).toMatch(/WSL, .*, is turned off for every user of the host until it is released/);
    expect(says).toMatch(/What is not saved there is lost; the files stay\./);
    expect(says).toMatch(/Docker Desktop stops when it runs on WSL/);
    expect(says).toMatch(/each user starts .* again by hand/);
    expect(says).toMatch(/What an attacker had in WSL's memory is lost too; its disk stays\./);
    expect(says).toMatch(/If the investigation needs that memory, take it before you confirm/);
    // A server others depend on, and that the product does not know what the host is for.
    expect(says).toMatch(/other computers depend on .* stops serving them/);
    expect(says).toMatch(/CyberGuard does not know what .* for/);
    // How it is lifted, from here and on the host.
    expect(says).toMatch(/until it is released here/);
    expect(says).toMatch(/cg-agent\.exe --release-isolation/);
    expect(says).toMatch(/administrator/);
    expect(within(element()).getByText(/--release-isolation/)).toHaveAttribute("translate", "no");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  test("asks for a reason and the code, and posts them for the host", async () => {
    const f = openOne("Isolate");
    expect(f.code()).toHaveAttribute("inputmode", "numeric");
    expect(f.code()).toHaveAttribute("autocomplete", "one-time-code");
    const confirm = f.form().getByRole("button", { name: "Confirm isolation" });
    expect(confirm).toBeDisabled();
    fireEvent.change(f.reason(), { target: { value: "x".repeat(501) } });
    expect(confirm).toBeDisabled();
    answer(200, { items: [ordered(1)] });
    f.give("Confirm isolation");
    const answers = await screen.findAllByTestId("order-answer");
    expect(sent()).toEqual([
      {
        url: "/api/response/isolate",
        body: {
          agent_ids: [id(1)],
          reason: "files encrypted, INC-4411",
          totp_code: "123456",
        },
      },
    ]);
    expect(answers).toHaveLength(1);
    expect(answers[0]).toHaveTextContent("WS-1");
    expect(answers[0]).toHaveTextContent(/Ordered/);
    expect(router.refresh).toHaveBeenCalledTimes(1);
    // The form is closed, and the code is kept nowhere.
    expect(screen.queryByRole("form")).toBeNull();
    expect(setItem).not.toHaveBeenCalled();
    expect(window.location.href).not.toContain("123456");
  });

  test("Cancel sends nothing and forgets what was typed", () => {
    const f = openOne("Isolate");
    fireEvent.change(f.reason(), { target: { value: "a reason" } });
    fireEvent.change(f.code(), { target: { value: "123456" } });
    fireEvent.click(f.form().getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("form")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Isolate" }));
    expect(f.reason()).toHaveValue("");
    expect(f.code()).toHaveValue("");
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("responsedash_ac_002 — the form of a release", () => {
  test("says what will happen and posts to its own handler", async () => {
    const f = openOne("Release");
    const says = text(f.element());
    expect(says).toMatch(/network/);
    expect(says).not.toMatch(/keeps only its connection/);
    answer(200, { items: [ordered(1)] });
    f.give("Confirm release", "a false alarm");
    await screen.findAllByTestId("order-answer");
    expect(sent()).toEqual([
      {
        url: "/api/response/release",
        body: { agent_ids: [id(1)], reason: "a false alarm", totp_code: "123456" },
      },
    ]);
  });
});

/** WS-1, last seen at a time, or never. */
const seen = (iso: string | null) => agentOf({ agent_id: id(1), hostname: "WS-1", last_seen: iso });

describe.each(["Isolate", "Release"] as const)(
  "responsedash_ac_002 — %s, a host last seen a while before the page read it",
  (action) => {
    test.each([
      ["2 minutes and 1 ms", "2026-12-25T09:58:29.999Z"],
      ["days", "2026-12-20T08:00:00.000Z"],
    ])("last seen %s before, the form says that the order expires in 15 minutes", (_n, at) => {
      const says = text(openOne(action, seen(at)).element());
      expect(says).toMatch(/not been seen in the last 2 minutes/);
      // On a page read long ago too, the host may have been seen since.
      expect(says).toMatch(/When this page was read, this host had not been seen/);
      expect(says).toMatch(/expires in 15 minutes/);
      expect(says).toContain(at);
    });

    test("a host that was never seen has the warning too", () => {
      const says = text(openOne(action, seen(null)).element());
      expect(says).toMatch(/never/);
      expect(says).toMatch(/expires in 15 minutes/);
    });

    test("a host seen 2 minutes before or less has none", () => {
      const says = text(openOne(action, seen("2026-12-25T09:58:30.000Z")).element());
      expect(says).not.toMatch(/2 minutes/);
      expect(says).not.toMatch(/expires in 15 minutes/);
    });

    test("of several hosts, the warning names those it is for", () => {
      render(
        <HostOrders
          hosts={[HOSTS[1] as AgentItem, seen("2026-12-25T09:00:00.000Z")]}
          readAt={READ_AT}
        />,
      );
      fireEvent.click(screen.getByRole("button", { name: action }));
      const warning = text(screen.getByTestId("hosts-away"));
      expect(warning).toContain("WS-1");
      expect(warning).not.toContain("WS-2");
    });
  },
);

/** The two pages with the hosts' orders, each as the api answers it with one host. */
const PAGES: [string, (host: AgentItem) => Promise<ReactElement>, () => void][] = [
  [
    "the agents' list",
    async (host) => {
      reads(host);
      return AgentsPage({ searchParams: Promise.resolve({}) });
    },
    () => fireEvent.click(screen.getByRole("checkbox", { name: "Select WS-1" })),
  ],
  [
    "a host's page",
    async (host) => {
      reads(host);
      return AgentPage({
        params: Promise.resolve({ id: host.agent_id }),
        searchParams: Promise.resolve({}),
      });
    },
    () => {},
  ],
];
function reads(host: AgentItem) {
  answerByPath(fetchMock, {
    "/v1/auth/session": [200, { user_id: "u", email: "ana@responsedash.test", role: "analyst" }],
    "/v1/agents": [200, { items: [host], next_cursor: null }],
    [`/v1/agents/${host.agent_id}`]: [200, host],
    "/v1/response/orders": [200, { items: [], next_cursor: null }],
  });
}

describe.each(PAGES)("responsedash_ac_002 — the warning on %s", (_name, page, select) => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["Date"], now: Date.parse(READ_AT) });
  });

  test("a host that was online when the page was read has none, however long the page is open", async () => {
    render(await page(HOSTS[0] as AgentItem));
    vi.setSystemTime("2026-12-25T11:00:30.000Z");
    select();
    fireEvent.click(screen.getByRole("button", { name: "Isolate" }));
    expect(screen.getByRole("form", { name: "Isolate WS-1" })).toBeInTheDocument();
    expect(screen.queryByTestId("hosts-away")).toBeNull();
  });

  test("a page read again counts from its new reading", async () => {
    const { rerender } = render(await page(seen("2026-12-25T10:00:00.000Z")));
    select();
    fireEvent.click(screen.getByRole("button", { name: "Isolate" }));
    expect(screen.queryByTestId("hosts-away")).toBeNull();
    // Silent since the first reading, then back.
    vi.setSystemTime("2026-12-25T10:02:00.001Z");
    rerender(await page(seen("2026-12-25T10:00:00.000Z")));
    expect(screen.getByTestId("hosts-away")).toHaveTextContent("WS-1");
    rerender(await page(seen("2026-12-25T10:01:50.000Z")));
    expect(screen.queryByTestId("hosts-away")).toBeNull();
  });
});

describe("responsedash_ac_002 — a selection of hosts", () => {
  const table = (items: AgentItem[] = HOSTS) =>
    render(<AgentsTable items={items} readAt={READ_AT} canRevoke={false} canOrder />);
  const pick = (...names: string[]) => {
    for (const name of names) {
      fireEvent.click(screen.getByRole("checkbox", { name: `Select ${name}` }));
    }
  };

  test.each([
    ["Isolate", "Confirm isolation", "/api/response/isolate"],
    ["Release", "Confirm release", "/api/response/release"],
  ])("%s on three selected hosts sends three ids", async (action, confirm, url) => {
    table();
    pick("WS-4", "WS-1", "WS-3");
    fireEvent.click(screen.getByRole("button", { name: action }));
    const f = formOf(`${action} 3 hosts`);
    for (const name of ["WS-1", "WS-3", "WS-4"]) expect(f.element()).toHaveTextContent(name);
    expect(f.element()).not.toHaveTextContent("WS-2");
    // The machines behind the hosts and their WSL, said of several.
    for (const said of [
      "Their Hyper-V virtual machines lose the network too.",
      "is turned off for every user of each host",
    ]) {
      expect(text(f.element()).includes(said)).toBe(action === "Isolate");
    }
    answer(200, { items: [ordered(1), ordered(3), ordered(4)] });
    f.give(confirm);
    await screen.findAllByTestId("order-answer");
    expect(sent()).toEqual([
      {
        url,
        body: {
          agent_ids: [id(1), id(3), id(4)],
          reason: "files encrypted, INC-4411",
          totp_code: "123456",
        },
      },
    ]);
    // The selection is over once it was ordered; what each host answered stays.
    for (const box of screen.getAllByRole("checkbox")) expect(box).not.toBeChecked();
    expect(screen.getAllByTestId("order-answer")).toHaveLength(3);
  });

  test("nothing selected, neither order can be given; the whole page can be selected at once", () => {
    table();
    expect(screen.getByRole("button", { name: "Isolate" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Release" })).toBeDisabled();
    const all = screen.getByRole("checkbox", { name: "Select every host of this page" });
    fireEvent.click(all);
    for (const n of [1, 2, 3, 4]) {
      expect(screen.getByRole("checkbox", { name: `Select WS-${n}` })).toBeChecked();
    }
    expect(screen.getByRole("status")).toHaveTextContent("4 hosts selected");
    fireEvent.click(all);
    expect(screen.getByRole("status")).toHaveTextContent("No host selected");
  });

  test("a host the page no longer lists is not ordered", async () => {
    const { rerender } = table();
    pick("WS-1", "WS-2");
    rerender(<AgentsTable items={HOSTS.slice(1)} readAt={READ_AT} canRevoke={false} canOrder />);
    fireEvent.click(screen.getByRole("button", { name: "Isolate" }));
    answer(200, { items: [ordered(2)] });
    formOf("Isolate WS-2").give("Confirm isolation");
    await screen.findAllByTestId("order-answer");
    expect(sent()[0]?.body.agent_ids).toEqual([id(2)]);
  });

  test("the form says beforehand which hosts take no orders", () => {
    table([
      HOSTS[0] as AgentItem,
      agentOf({ agent_id: id(2), hostname: "WS-2", response: { status: "no_key" } }),
    ]);
    pick("WS-1", "WS-2");
    fireEvent.click(screen.getByRole("button", { name: "Isolate" }));
    const notes = text(screen.getByTestId("hosts-not-ready"));
    expect(notes).toContain("WS-2");
    expect(notes).toMatch(/key/);
    expect(notes).not.toContain("WS-1");
  });

  test("each refusal is shown by its host, in words, beside the hosts that were ordered", async () => {
    const codes: [string, RegExp][] = [
      ["unknown_agent", /no longer/],
      ["agent_revoked", /revoked/],
      ["no_channel", /version cannot take orders/],
      ["no_key", /without/],
      ["other_key", /another/],
      ["too_many_pending", /16 orders/],
    ];
    const items = codes.map((_c, n) => agentOf({ agent_id: id(n + 1), hostname: `WS-${n + 1}` }));
    const last = agentOf({ agent_id: id(9), hostname: "WS-9" });
    table([...items, last]);
    fireEvent.click(screen.getByRole("checkbox", { name: "Select every host of this page" }));
    fireEvent.click(screen.getByRole("button", { name: "Isolate" }));
    answer(200, { items: [...codes.map(([code], n) => refused(n + 1, code)), ordered(9)] });
    formOf("Isolate 7 hosts").give("Confirm isolation");
    const rows = await screen.findAllByTestId("order-answer");
    expect(rows).toHaveLength(7);
    const of = (name: string) => {
      const row = rows.find((r) => within(r).queryByText(name) !== null);
      if (!row) throw new Error(`no answer for ${name}`);
      return text(row);
    };
    codes.forEach(([code, words], n) => {
      expect(of(`WS-${n + 1}`), code).toMatch(/Not ordered/);
      expect(of(`WS-${n + 1}`), code).toMatch(words);
      expect(of(`WS-${n + 1}`), code).not.toContain(code);
    });
    expect(of("WS-9")).toMatch(/Ordered/);
    expect(of("WS-9")).not.toMatch(/Not ordered/);
    expect(screen.getByRole("region", { name: "Answer" })).toHaveTextContent(
      "1 of 7 hosts ordered",
    );
  });

  test("a host whose order may not have been written is not said to have none", async () => {
    table([
      agentOf({ agent_id: id(1), hostname: "WS-1" }),
      agentOf({ agent_id: id(2), hostname: "WS-2" }),
    ]);
    fireEvent.click(screen.getByRole("checkbox", { name: "Select every host of this page" }));
    fireEvent.click(screen.getByRole("button", { name: "Isolate" }));
    answer(200, { items: [refused(1, "unavailable"), refused(2, "unavailable")] });
    formOf("Isolate 2 hosts").give("Confirm isolation");
    const rows = await screen.findAllByTestId("order-answer");
    expect(rows).toHaveLength(2);
    for (const row of rows) {
      expect(text(row)).toMatch(/could not be recorded/);
      expect(text(row)).toMatch(/Look at the orders/);
      expect(text(row)).not.toMatch(/Not ordered/);
    }
    // The orders are a step away though none is known to be there.
    expect(screen.getByRole("link", { name: "Follow the orders" })).toHaveAttribute(
      "href",
      "/response",
    );
  });

  test("without the right to order, no row can be selected and no order is offered", () => {
    render(<AgentsTable items={HOSTS} readAt={READ_AT} canRevoke={false} canOrder={false} />);
    expect(screen.queryByRole("checkbox")).toBeNull();
    expect(screen.queryByRole("button", { name: "Isolate" })).toBeNull();
  });
});

describe("responsedash_ac_002 — an order's refusals", () => {
  test("a refused code is said in words, the session standing, and the next one can be given", async () => {
    const f = openOne("Isolate");
    answer(403, { error: "totp_rejected" });
    f.give("Confirm isolation", "a reason", "111111");
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "The code was not accepted: it is wrong or already used. Give the authenticator's next code",
    );
    expect(router.push).not.toHaveBeenCalled();
    // What was typed stays, the code aside.
    expect(f.reason()).toHaveValue("a reason");
    expect(f.code()).toHaveValue("");
    answer(200, { items: [ordered(1)] });
    f.give("Confirm isolation", "a reason", "222222");
    await screen.findAllByTestId("order-answer");
    expect(sent().at(-1)?.body.totp_code).toBe("222222");
    expect(screen.queryByRole("alert")).toBeNull();
  });

  test.each([
    [429, "rate_limited", "Too many codes were refused; try again 15 minutes after the last one"],
    [400, "bad_request", "a reason of 1 to 500 characters and the code's six digits"],
    [403, "forbidden", "The request was refused"],
  ])("a %i %s says why", async (status, error, words) => {
    const f = openOne("Isolate");
    answer(status, { error });
    f.give("Confirm isolation");
    expect(await screen.findByRole("alert")).toHaveTextContent(words);
    expect(f.code()).toHaveValue("");
    expect(screen.queryByTestId("order-answer")).toBeNull();
  });

  // A failure half-way leaves the orders already made, which the answer does not name (SPEC-037
  // §Operational §2, *One code, one submission*).
  test.each([
    [503, { error: "unavailable" }],
    [502, { error: "upstream" }],
    [200, { ok: true }],
  ])("a %i that names no host sends the reader to the orders", async (status, body) => {
    const f = openOne("Isolate");
    answer(status, body);
    f.give("Confirm isolation");
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(/may have been given/);
    expect(within(alert).getByRole("link")).toHaveAttribute("href", "/response");
    expect(router.refresh).toHaveBeenCalledTimes(1);
    expect(f.code()).toHaveValue("");
  });

  test("a session the api no longer holds goes to the login", async () => {
    const f = openOne("Release");
    answer(401, { error: "unauthorized" });
    f.give("Confirm release");
    await waitFor(() => expect(router.push).toHaveBeenCalledWith("/login"));
  });
});
