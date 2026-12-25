import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { type UserItem, UsersAdmin } from "../src/components/users-admin";

// responsedash_ac_002, its half on the acts on users — SPEC-037 §Operational §2 and §10: the forms
// of the five acts that let someone order (a new user, an invitation, a reset, a role, an enabled
// account) have the code's field, the one the password form has, send it through the dashboard's
// handlers, and say in words that a code was refused or that too many were, the session standing.
// Disabling a user and withdrawing an invitation ask for none. (The orders' forms come with their
// pages; the handlers are dash_ac_009's.)

const router = vi.hoisted(() => ({ push: vi.fn(), refresh: vi.fn() }));
vi.mock("next/navigation", () => ({ useRouter: () => router }));

const SELF = "33333333-3333-3333-3333-333333333333";
const INVITED = "55555555-5555-5555-5555-555555555555";
const ENROLLED = "66666666-6666-6666-6666-666666666666";
const DISABLED = "77777777-7777-7777-7777-777777777777";
const ISSUED = { token: "Zm9yLXJlc3BvbnNlZGFzaC1hYy0wMDI", expires_at: "2026-12-28T10:00:00.000Z" };

const user = (user_id: string, name: string, over: Partial<UserItem> = {}): UserItem => ({
  user_id,
  email: `${name}@responsedash002.test`,
  role: "viewer",
  status: "active",
  totp_enrolled: true,
  invitation: null,
  ...over,
});
const USERS: UserItem[] = [
  user(SELF, "admin", { role: "admin" }),
  user(INVITED, "invited", {
    totp_enrolled: false,
    invitation: { purpose: "invite", expires_at: "2026-12-28T10:00:00.000Z", expired: false },
  }),
  user(ENROLLED, "enrolled"),
  user(DISABLED, "disabled", { status: "disabled" }),
];

const fetchMock = vi.fn(async (_url: URL | string, _init?: RequestInit) => new Response(null));

function answer(status: number, body?: unknown) {
  fetchMock.mockResolvedValueOnce(
    new Response(body === undefined ? null : JSON.stringify(body), { status }),
  );
}

const setItem = vi.spyOn(Storage.prototype, "setItem");

beforeEach(() => {
  fetchMock.mockReset();
  router.push.mockReset();
  router.refresh.mockReset();
  setItem.mockClear();
  vi.stubGlobal("fetch", fetchMock);
  render(
    <UsersAdmin page={{ items: USERS, next_cursor: null }} selfId={SELF} cursor={undefined} />,
  );
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const row = (name: string) => {
  const tr = screen.getByText(`${name}@responsedash002.test`).closest("tr");
  if (!tr) throw new Error(`no row for ${name}`);
  return within(tr);
};

/** Every request the page sent: its URL and its body. */
const sent = () =>
  fetchMock.mock.calls.map(([url, init]) => ({
    url: String(url),
    body: JSON.parse(String(init?.body)),
  }));

interface Act {
  name: string;
  /** What the admin does before the code; the form's own accessible name is its return. */
  open: () => string;
  confirm: string;
  url: string;
  body: Record<string, string>;
  ok: [number, unknown];
}

const ACTS: Act[] = [
  {
    name: "a new user",
    open: () => {
      fireEvent.change(screen.getByLabelText("Email"), {
        target: { value: "new@responsedash002.test" },
      });
      fireEvent.change(screen.getByLabelText("Role"), { target: { value: "analyst" } });
      return "New user";
    },
    confirm: "Create user",
    url: "/api/users",
    body: { email: "new@responsedash002.test", role: "analyst" },
    ok: [201, { user_id: ENROLLED, invitation: ISSUED }],
  },
  {
    name: "a new invitation",
    open: () => {
      fireEvent.click(row("invited").getByRole("button", { name: "New invitation" }));
      return "New invitation of invited@responsedash002.test";
    },
    confirm: "Confirm invitation",
    url: `/api/users/${INVITED}/invitation`,
    body: {},
    ok: [201, ISSUED],
  },
  {
    name: "a reset",
    open: () => {
      fireEvent.click(row("enrolled").getByRole("button", { name: "Reset" }));
      return "Reset enrolled@responsedash002.test";
    },
    confirm: "Confirm reset",
    url: `/api/users/${ENROLLED}/reset`,
    body: {},
    ok: [201, ISSUED],
  },
  {
    name: "a change of role",
    open: () => {
      fireEvent.change(screen.getByLabelText("Role of enrolled@responsedash002.test"), {
        target: { value: "analyst" },
      });
      fireEvent.click(row("enrolled").getByRole("button", { name: "Change role" }));
      return "Change role of enrolled@responsedash002.test";
    },
    confirm: "Confirm role",
    url: `/api/users/${ENROLLED}/role`,
    body: { role: "analyst" },
    ok: [200, { ok: true }],
  },
  {
    name: "an enabled account",
    open: () => {
      fireEvent.click(row("disabled").getByRole("button", { name: "Enable" }));
      return "Enable disabled@responsedash002.test";
    },
    confirm: "Confirm enable",
    url: `/api/users/${DISABLED}/status`,
    body: { status: "active" },
    ok: [200, { ok: true }],
  },
];

describe.each(ACTS)("responsedash_ac_002 — $name", ({ open, confirm, url, body, ok }) => {
  /** The act's form, opened, and its code's field. */
  function opened() {
    const name = open();
    const form = () => within(screen.getByRole("form", { name }));
    return { form, field: () => form().getByLabelText("Authenticator code") };
  }

  function give(act: ReturnType<typeof opened>, code: string) {
    fireEvent.change(act.field(), { target: { value: code } });
    fireEvent.click(act.form().getByRole("button", { name: confirm }));
  }

  test("asks for the code in the password form's field, and sends nothing before its confirmation", async () => {
    const act = opened();
    expect(act.field()).toHaveAttribute("inputmode", "numeric");
    expect(act.field()).toHaveAttribute("autocomplete", "one-time-code");
    expect(act.field()).toHaveValue("");
    expect(fetchMock).not.toHaveBeenCalled();
    answer(...ok);
    give(act, "123456");
    await waitFor(() => expect(router.refresh).toHaveBeenCalledTimes(1));
    expect(sent()).toEqual([{ url, body: { ...body, totp_code: "123456" } }]);
    // The code is kept nowhere: not on the page, in the browser's storage or in a URL.
    for (const input of screen.queryAllByLabelText("Authenticator code")) {
      expect(input).toHaveValue("");
    }
    expect(setItem).not.toHaveBeenCalled();
    expect(window.location.href).not.toContain("123456");
  });

  test("a refused code is said in words, the session standing, and the next one can be given", async () => {
    const act = opened();
    answer(403, { error: "totp_rejected" });
    give(act, "111111");
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "The code was not accepted: it is wrong or already used. Give the authenticator's next code",
    );
    expect(router.push).not.toHaveBeenCalled();
    expect(router.refresh).not.toHaveBeenCalled();
    expect(screen.queryByLabelText("Invitation link")).toBeNull();
    expect(act.field()).toHaveValue("");
    // What the admin had chosen is still there.
    answer(...ok);
    give(act, "222222");
    await waitFor(() => expect(router.refresh).toHaveBeenCalledTimes(1));
    expect(sent().at(-1)).toEqual({ url, body: { ...body, totp_code: "222222" } });
    expect(screen.queryByRole("alert")).toBeNull();
  });

  test("too many refused codes are said in words", async () => {
    const act = opened();
    answer(429, { error: "rate_limited" });
    give(act, "123456");
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Too many codes were refused; try again 15 minutes after the last one",
    );
    expect(router.push).not.toHaveBeenCalled();
    expect(act.field()).toHaveValue("");
  });

  test("a code that is not six digits is said in words", async () => {
    const act = opened();
    answer(400, { error: "bad_request" });
    give(act, "123");
    expect(await screen.findByRole("alert")).toHaveTextContent("the code's six digits");
  });

  test("a refusal that is not the code's is not said to be, and a lost session goes to the login", async () => {
    const act = opened();
    answer(403, { error: "forbidden" });
    give(act, "123456");
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("The request was refused");
    expect(alert).not.toHaveTextContent("code");
    answer(401, { error: "unauthorized" });
    give(act, "123456");
    await waitFor(() => expect(router.push).toHaveBeenCalledWith("/login"));
  });
});

test("responsedash_ac_002: a row's form closes on Cancel and on another act, its code forgotten", () => {
  fireEvent.click(row("enrolled").getByRole("button", { name: "Reset" }));
  const reset = within(screen.getByRole("form", { name: "Reset enrolled@responsedash002.test" }));
  fireEvent.change(reset.getByLabelText("Authenticator code"), { target: { value: "123456" } });
  fireEvent.click(reset.getByRole("button", { name: "Cancel" }));
  expect(screen.queryByRole("form", { name: "Reset enrolled@responsedash002.test" })).toBeNull();
  fireEvent.click(row("enrolled").getByRole("button", { name: "Reset" }));
  const again = within(
    screen.getByRole("form", { name: "Reset enrolled@responsedash002.test" }),
  ).getByLabelText("Authenticator code");
  expect(again).toHaveValue("");
  fireEvent.change(again, { target: { value: "123456" } });

  fireEvent.click(row("disabled").getByRole("button", { name: "Enable" }));
  expect(screen.queryByRole("form", { name: "Reset enrolled@responsedash002.test" })).toBeNull();
  expect(
    within(
      screen.getByRole("form", { name: "Enable disabled@responsedash002.test" }),
    ).getByLabelText("Authenticator code"),
  ).toHaveValue("");
  expect(fetchMock).not.toHaveBeenCalled();
});

test("responsedash_ac_002: a role put back while its form is open cannot be confirmed", () => {
  const select = screen.getByLabelText("Role of enrolled@responsedash002.test");
  fireEvent.change(select, { target: { value: "analyst" } });
  fireEvent.click(row("enrolled").getByRole("button", { name: "Change role" }));
  const confirm = () => row("enrolled").getByRole("button", { name: "Confirm role" });
  expect(confirm()).toBeEnabled();
  fireEvent.change(select, { target: { value: "viewer" } });
  expect(confirm()).toBeDisabled();
});

test("responsedash_ac_002: disabling a user and withdrawing an invitation ask for no code", async () => {
  // The new user's field alone, before and after.
  expect(screen.getAllByLabelText("Authenticator code")).toHaveLength(1);
  answer(200, { ok: true });
  fireEvent.click(row("enrolled").getByRole("button", { name: "Disable" }));
  await waitFor(() => expect(router.refresh).toHaveBeenCalledTimes(1));
  answer(204);
  fireEvent.click(row("invited").getByRole("button", { name: "Withdraw invitation" }));
  await waitFor(() => expect(router.refresh).toHaveBeenCalledTimes(2));
  expect(sent()).toEqual([
    { url: `/api/users/${ENROLLED}/status`, body: { status: "disabled" } },
    { url: `/api/users/${INVITED}/invitation/withdraw`, body: {} },
  ]);
  expect(screen.getAllByLabelText("Authenticator code")).toHaveLength(1);
});
