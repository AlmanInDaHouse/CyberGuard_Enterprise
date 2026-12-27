import { handleAiRead } from "@/lib/api/ai-handler";
import { apiBaseUrl } from "@/lib/api/client";
import { httpExplorerApi } from "@/lib/api/explorer-handler";

/** `GET /api/ai/copies/<id>`, the api's `GET /v1/ai/copies/:id` (SPEC-039 §Operational §10). */
export async function GET(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  return handleAiRead(req, httpExplorerApi(apiBaseUrl()), (x) => `/v1/ai/copies/${x}`, id);
}

/** None: Next would answer it with the `GET`, which records the read of a copy, and show nothing. */
export function HEAD() {
  return new Response(null, {
    status: 405,
    headers: { allow: "GET", "cache-control": "no-store" },
  });
}
