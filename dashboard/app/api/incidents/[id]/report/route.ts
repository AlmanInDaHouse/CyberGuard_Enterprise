import { apiBaseUrl } from "@/lib/api/client";
import { DOWNLOADS, handleDownload, httpDownloadApi } from "@/lib/api/downloads";

/** `GET /api/incidents/[id]/report`, the api's `GET /v1/incidents/:id/report`, streamed as a
 *  download (SPEC-026 §Operational §9). */
export async function GET(req: Request, ctx: { params: Promise<{ id: string }> }) {
  const { id } = await ctx.params;
  return handleDownload(req, httpDownloadApi(apiBaseUrl()), DOWNLOADS.report, id);
}
