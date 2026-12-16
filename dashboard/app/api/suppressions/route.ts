import { apiBaseUrl } from "@/lib/api/client";
import { httpAuthApi } from "@/lib/auth/api";
import { MUTATIONS, handleMutation } from "@/lib/auth/mutations";

/** `POST /api/suppressions`, the api's `POST /v1/suppressions` (SPEC-031 §Operational §7). */
export async function POST(req: Request) {
  return handleMutation(req, httpAuthApi(apiBaseUrl()), MUTATIONS.suppressionCreate);
}
