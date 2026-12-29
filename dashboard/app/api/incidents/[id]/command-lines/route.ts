import { apiBaseUrl } from "@/lib/api/client";
import { httpExplorerApi } from "@/lib/api/explorer-handler";
import { handleRead, noHead } from "@/lib/api/read-handler";

/** `GET /api/incidents/<id>/command-lines`, the api's `GET /v1/incidents/:id/command-lines` (SPEC-041
 *  §Operational §6). */
export async function GET(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const api = httpExplorerApi(apiBaseUrl());
  return handleRead(req, api, (x) => `/v1/incidents/${x}/command-lines`, id);
}

export const HEAD = noHead;
