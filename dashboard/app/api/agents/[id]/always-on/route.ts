import { apiBaseUrl } from "@/lib/api/client";
import { httpAuthApi } from "@/lib/auth/api";
import { MUTATIONS, handleMutation } from "@/lib/auth/mutations";

/** `POST /api/agents/[id]/always-on`, the api's `POST /v1/agents/:id/always-on` (SPEC-036 Amendment
 *  2026-12-25 §5). */
export async function POST(req: Request, ctx: { params: Promise<{ id: string }> }) {
  const { id } = await ctx.params;
  return handleMutation(req, httpAuthApi(apiBaseUrl()), MUTATIONS.agentAlwaysOn, id);
}
