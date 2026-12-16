import { apiBaseUrl } from "@/lib/api/client";
import { httpAuthApi } from "@/lib/auth/api";
import { MUTATIONS, handleMutation } from "@/lib/auth/mutations";

/** `POST /api/suppressions/[id]/expiry`, the api's `POST /v1/suppressions/:id/expiry` (SPEC-031
 *  §Operational §7). */
export async function POST(req: Request, ctx: { params: Promise<{ id: string }> }) {
  const { id } = await ctx.params;
  return handleMutation(req, httpAuthApi(apiBaseUrl()), MUTATIONS.suppressionExpiry, id);
}
