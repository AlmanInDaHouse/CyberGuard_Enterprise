import { apiBaseUrl } from "@/lib/api/client";
import { httpAuthApi } from "@/lib/auth/api";
import { MUTATIONS, handleMutation } from "@/lib/auth/mutations";

/** `POST /api/ai/copies`, the api's `POST /v1/ai/copies` (SPEC-039 §Operational §10). */
export async function POST(req: Request) {
  return handleMutation(req, httpAuthApi(apiBaseUrl()), MUTATIONS.aiCopy);
}
