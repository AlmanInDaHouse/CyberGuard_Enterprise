import { apiBaseUrl } from "@/lib/api/client";
import { httpAuthApi } from "@/lib/auth/api";
import { MUTATIONS, handleMutation } from "@/lib/auth/mutations";

/** `POST /api/response/release`, the api's `POST /v1/response/release` (SPEC-037 §Operational §10). */
export async function POST(req: Request) {
  return handleMutation(req, httpAuthApi(apiBaseUrl()), MUTATIONS.responseRelease);
}
