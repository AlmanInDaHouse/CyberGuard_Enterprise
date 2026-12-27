/** GET from one of the dashboard's handlers, as `postJson` posts. `now` is the server's time at the
 *  answer, which its `Date` says, and the browser's when it does not. */
export async function getJson(
  path: string,
): Promise<{ status: number; body: unknown; now: number }> {
  try {
    const res = await fetch(path, { cache: "no-store" });
    const now = Date.parse(res.headers.get("date") ?? "") || Date.now();
    return { status: res.status, body: await res.json().catch(() => undefined), now };
  } catch {
    return { status: 0, body: undefined, now: Date.now() };
  }
}

/** POST a JSON body to one of the dashboard's handlers from the browser: its status and its
 *  body, or status 0 when it did not answer. */
export async function postJson(
  path: string,
  body: unknown,
): Promise<{ status: number; body: unknown }> {
  try {
    const res = await fetch(path, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
    let parsed: unknown;
    try {
      parsed = await res.json();
    } catch {
      parsed = undefined;
    }
    return { status: res.status, body: parsed };
  } catch {
    return { status: 0, body: undefined };
  }
}
