import { apiBaseUrl } from "@/lib/api/client";
import { EXPLORER_ROUTES, handleExplorer, httpExplorerApi } from "@/lib/api/explorer-handler";

/** `POST /api/events/timeline`, the api's `GET /v1/events/timeline` with the body's members in
 *  its query string (SPEC-032 §Data contracts §8). */
export async function POST(req: Request) {
  return handleExplorer(req, httpExplorerApi(apiBaseUrl()), EXPLORER_ROUTES.timeline);
}
