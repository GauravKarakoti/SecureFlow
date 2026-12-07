/**
 * POST /api/findings/[id]/issue - Create a GitHub issue from a security finding.
 * GET  /api/findings/[id]/issue - Get pre-filled issue template and creation status.
 *
 * Implements Issue #1987.
 */

import { NextRequest, NextResponse } from "next/server";
import { auth } from "@/auth";
import { withErrorHandler, AppError } from "@/lib/middleware/error-handler";
import { validateRequest } from "@/lib/middleware/validate";
import { findingsIssueBodySchema, idParamsSchema } from "@/lib/validation/schemas";
import { getFindingIssuePrefill, createIssueForFinding } from "@/lib/actions/finding-issues";
import {
  IDEMPOTENCY_KEY_HEADER,
  withIdempotencyResponse,
} from "@/lib/idempotency/idempotency-store";

export const dynamic = "force-dynamic";

export const GET = withErrorHandler(
  async (req: NextRequest, context: { params: Promise<{ id: string }> }) => {
    const validation = await validateRequest(req, { params: idParamsSchema }, context);
    if (!validation.ok) {
      return validation.response;
    }
    const { id } = validation.data.params;
    const result = await getFindingIssuePrefill(id);

    if (!result.ok) {
      const status =
        result.error === "Unauthorized" ? 401 : result.error?.includes("not found") ? 404 : 400;
      throw new AppError(result.error || "Failed to load prefill", status);
    }

    return NextResponse.json(result);
  },
);

export const POST = withErrorHandler(
  async (req: NextRequest, context: { params: Promise<{ id: string }> }) => {
    const validation = await validateRequest(
      req,
      {
        params: idParamsSchema,
        body: findingsIssueBodySchema.optional(),
        allowEmptyBody: true,
      },
      context,
    );
    if (!validation.ok) {
      return validation.response;
    }
    const { id } = validation.data.params;
    const body = validation.data.body;

    const executeCreate = async (): Promise<{ status: number; body: unknown }> => {
      const result = await createIssueForFinding(id, body);

      if (!result.ok) {
        if (result.error?.includes("Permission denied") || result.error?.includes("Unauthorized")) {
          return { status: 403, body: { ok: false, error: result.error } };
        }
        if (result.error?.includes("not found")) {
          return { status: 404, body: { ok: false, error: result.error } };
        }
        if (result.error?.includes("already been created")) {
          return {
            status: 409,
            body: { ok: false, error: result.error, issueUrl: result.issueUrl },
          };
        }
        return {
          status: 400,
          body: { ok: false, error: result.error || "Failed to create issue" },
        };
      }

      return { status: 201, body: result };
    };

    const rawIdempotencyKey = req.headers.get(IDEMPOTENCY_KEY_HEADER);
    if (rawIdempotencyKey !== null) {
      let userId = "anonymous";
      try {
        const session = await auth();
        if (session?.user?.id) {
          userId = session.user.id;
        }
      } catch {
        // Defer auth errors to createIssueForFinding when session helper is stubbed in route tests
      }

      return withIdempotencyResponse(
        req,
        {
          userId,
          scope: `POST:/api/findings/${id}/issue`,
          body: body ?? {},
        },
        executeCreate,
      );
    }

    const outcome = await executeCreate();
    if (outcome.status === 409) {
      return NextResponse.json(outcome.body, { status: 409 });
    }
    if (outcome.status >= 400) {
      const errMsg = (outcome.body as { error?: string })?.error || "Failed to create issue";
      throw new AppError(errMsg, outcome.status);
    }

    return NextResponse.json(outcome.body, { status: outcome.status });
  },
);
