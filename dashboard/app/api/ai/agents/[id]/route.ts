import { handleAiRead } from "@/lib/api/ai-handler";
import { apiBaseUrl } from "@/lib/api/client";
import { httpExplorerApi } from "@/lib/api/explorer-handler";

/** `GET /api/ai/agents/<id>`, the api's `GET /v1/agents/:id/ai` (SPEC-039 §Operational §10). */
export async function GET(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  return handleAiRead(req, httpExplorerApi(apiBaseUrl()), (x) => `/v1/agents/${x}/ai`, id);
}
