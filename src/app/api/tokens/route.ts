/**
 * GET  /api/tokens - List personal API tokens for the signed-in user.
 * POST /api/tokens - Create a new personal API token (supports Idempotency-Key #2138).
 */

import { NextRequest, NextResponse } from "next/server";
import { auth } from "@/auth";
import { withErrorHandler } from "@/lib/middleware/error-handler";
import { withRateLimit, TIERS } from "@/lib/middleware/rate-limit";
import { validateRequest } from "@/lib/middleware/validate";
import { createApiTokenBodySchema } from "@/lib/validation/schemas";
import { createApiToken, getApiTokens, type CreateApiTokenInput } from "@/lib/actions/settings";
import { withIdempotencyResponse } from "@/lib/idempotency/idempotency-store";

export const dynamic = "force-dynamic";

export const GET = withRateLimit(
  withErrorHandler(async () => {
    const session = await auth();
    if (!session?.user?.id) {
      return NextResponse.json({ ok: false, error: "Unauthorized" }, { status: 401 });
    }

    const tokens = await getApiTokens();
    return NextResponse.json({ ok: true, tokens });
  }) as (req: NextRequest) => Promise<NextResponse>,
  { ...TIERS.STANDARD, keyPrefix: "tokens:list" },
);

export const POST = withRateLimit(
  withErrorHandler(async (req: NextRequest) => {
    const session = await auth();
    const userId = session?.user?.id;
    if (!userId) {
      return NextResponse.json({ ok: false, error: "Unauthorized" }, { status: 401 });
    }

    const validation = await validateRequest(req, { body: createApiTokenBodySchema });
    if (!validation.ok) {
      return validation.response;
    }
    const body = validation.data.body as CreateApiTokenInput;

    return withIdempotencyResponse(
      req,
      {
        userId,
        scope: "POST:/api/tokens",
        body,
      },
      async () => {
        const result = await createApiToken(body);
        if (!result.success) {
          const status = result.error?.toLowerCase().includes("permission denied") ? 403 : 400;
          return {
            status,
            body: {
              ok: false,
              success: false,
              error: result.error || "Failed to create API token",
            },
          };
        }
        return {
          status: 201,
          body: { ok: true, ...result },
        };
      },
    );
  }),
  { ...TIERS.STANDARD, keyPrefix: "tokens:create" },
);
