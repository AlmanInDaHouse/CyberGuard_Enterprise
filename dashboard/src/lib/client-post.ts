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
