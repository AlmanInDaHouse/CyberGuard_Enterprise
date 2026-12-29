import { apiBaseUrl } from "@/lib/api/client";
import { httpExplorerApi } from "@/lib/api/explorer-handler";
import { handleRead, noHead } from "@/lib/api/read-handler";

/** `GET /api/ai/copies/<id>`, the api's `GET /v1/ai/copies/:id` (SPEC-039 §Operational §10). */
export async function GET(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  return handleRead(req, httpExplorerApi(apiBaseUrl()), (x) => `/v1/ai/copies/${x}`, id);
}

export const HEAD = noHead;
