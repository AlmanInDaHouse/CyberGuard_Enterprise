import { apiBaseUrl } from "@/lib/api/client";
import { httpExplorerApi } from "@/lib/api/explorer-handler";
import { handleRead, noHead } from "@/lib/api/read-handler";

/** `GET /api/events/<id>/command-line?agent_id=<id>&event_time=<time>`, the api's
 *  `GET /v1/events/:id/command-line` (SPEC-041 §Operational §6). The query goes on as it came: which
 *  parameters it takes, and in what form, is the api's to say. */
export async function GET(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const api = httpExplorerApi(apiBaseUrl());
  const { search } = new URL(req.url);
  return handleRead(req, api, (x) => `/v1/events/${x}/command-line${search}`, id);
}

export const HEAD = noHead;
