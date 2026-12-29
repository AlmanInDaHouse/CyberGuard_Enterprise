import { type Answer, boundedText, browserCookies, isSameOrigin, respond } from "../auth/handlers";
import { UUID } from "../auth/mutations";
import { MARKS_PER_REQUEST } from "./ai";
import type { ExplorerApi } from "./explorer-handler";
import { FORBIDDEN, UNAUTHORIZED, pass } from "./read-handler";

// SPEC-039 §Operational §10: the dashboard's handler of the AI's marks, which a page asks for once it
// is shown, so that no page waits for the AI. The AI's reads by an id are `handleRead`'s. It calls the
// api on the server with the session alone; nothing here logs a body or a token.

const BAD_REQUEST: Answer = { status: 400, body: { error: "bad_request" } };

/** 100 pairs take some 7.7 KiB. */
const MARKS_BODY_LIMIT = 16 * 1024;

/** A body of `{ "pairs": ["<agent_id>.<event_id>", …] }`, 1 to 100 of them, as the api's query has
 *  them; null for any other. */
async function readPairs(req: Request): Promise<string | null> {
  let parsed: unknown;
  try {
    parsed = JSON.parse((await boundedText(req, MARKS_BODY_LIMIT)) ?? "");
  } catch {
    return null;
  }
  if (typeof parsed !== "object" || parsed === null) return null;
  const { pairs, ...more } = parsed as { pairs?: unknown };
  if (Object.keys(more).length > 0 || !Array.isArray(pairs)) return null;
  if (pairs.length === 0 || pairs.length > MARKS_PER_REQUEST) return null;
  const isPair = (p: unknown) => {
    const ids = typeof p === "string" ? p.split(".") : [];
    return ids.length === 2 && ids.every((id) => UUID.test(id));
  };
  return pairs.every(isPair) ? pairs.join(",") : null;
}

/** `POST /api/ai/marks`: the marks of the events a page shows. The pairs are in the body, as the
 *  explorer's filters are, and in a query string on the internal leg alone. */
export async function handleMarks(req: Request, api: ExplorerApi): Promise<Response> {
  if (!isSameOrigin(req)) return respond(FORBIDDEN);
  const { session } = browserCookies(req);
  if (!session) return respond(UNAUTHORIZED);
  const pairs = await readPairs(req);
  if (pairs === null) return respond(BAD_REQUEST);
  return pass(req, api, session, `/v1/ai/marks?pairs=${pairs}`);
}
