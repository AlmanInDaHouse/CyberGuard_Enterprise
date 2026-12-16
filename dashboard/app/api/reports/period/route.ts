import { apiBaseUrl } from "@/lib/api/client";
import { handlePeriodReport, httpDownloadApi } from "@/lib/api/downloads";

/** `GET /api/reports/period?from=&to=`, the api's `GET /v1/reports/period`, streamed as a
 *  download (SPEC-033 §Operational §4). */
export async function GET(req: Request) {
  return handlePeriodReport(req, httpDownloadApi(apiBaseUrl()));
}
