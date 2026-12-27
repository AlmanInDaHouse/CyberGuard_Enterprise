import { handleMarks } from "@/lib/api/ai-handler";
import { apiBaseUrl } from "@/lib/api/client";
import { httpExplorerApi } from "@/lib/api/explorer-handler";

/** `POST /api/ai/marks`, the api's `GET /v1/ai/marks` (SPEC-039 §Operational §10). */
export async function POST(req: Request) {
  return handleMarks(req, httpExplorerApi(apiBaseUrl()));
}
