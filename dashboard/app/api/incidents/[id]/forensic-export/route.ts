import { apiBaseUrl } from "@/lib/api/client";
import { DOWNLOADS, handleDownload, httpDownloadApi } from "@/lib/api/downloads";

/** `GET /api/incidents/[id]/forensic-export`, the api's `GET /v1/incidents/:id/forensic-export`,
 *  streamed as a download (SPEC-026 §Operational §9). */
export async function GET(req: Request, ctx: { params: Promise<{ id: string }> }) {
  const { id } = await ctx.params;
  return handleDownload(req, httpDownloadApi(apiBaseUrl()), DOWNLOADS.forensicExport, id);
}
