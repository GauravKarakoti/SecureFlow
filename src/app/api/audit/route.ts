import { NextRequest, NextResponse } from "next/server";
import { auth } from "@/auth";
import { authenticateUserOrToken } from "@/lib/auth/api-token";
import prisma from "@/lib/prisma";
import { withErrorHandler, AppError } from "@/lib/middleware/error-handler";
import { validateRequest } from "@/lib/middleware/validate";
import { auditLogQuerySchema } from "@/lib/validation/schemas";
import { withRateLimit } from "@/lib/middleware/rate-limit";
import { decodeCursor, encodeCursor, buildCursorWhere } from "@/lib/pagination/cursor";
import { conditionalJsonResponse } from "@/lib/http/etag";

export const dynamic = "force-dynamic";

const handler = withErrorHandler(
  async function GET(req: NextRequest) {
    const authRes = await authenticateUserOrToken(req, { requiredScopes: ["audit:read"] });
    if (!authRes.ok) {
      throw new AppError(authRes.message, authRes.status);
    }
    const userId = authRes.userId;

    const validation = await validateRequest(req, { query: auditLogQuerySchema });
    if (!validation.ok) {
      return validation.response;
    }
    const {
      limit = 20,
      cursor = null,
      action,
      decision,
      search,
      mergedCritical,
    } = validation.data.query;

    const decodedCursor = decodeCursor(cursor);

    const baseWhere: any = { userId };
    if (mergedCritical === "1" || mergedCritical === "true") {
      baseWhere.action = "MERGED_WITH_CRITICAL_FINDINGS";
    } else if (action) {
      baseWhere.action = action;
    }
    if (decision) baseWhere.decision = decision;
    if (search) {
      baseWhere.OR = [
        { action: { contains: search, mode: "insensitive" } },
        { resource: { contains: search, mode: "insensitive" } },
        { decision: { contains: search, mode: "insensitive" } },
      ];
    }

    const where: any = {
      ...baseWhere,
      ...buildCursorWhere(decodedCursor, "timestamp"),
    };

    const [rawItems, total] = await Promise.all([
      prisma.auditLog.findMany({
        where,
        orderBy: [{ timestamp: "desc" }, { id: "desc" }],
        take: limit + 1,
      }),
      prisma.auditLog.count({ where: baseWhere }),
    ]);

    const hasMore = rawItems.length > limit;
    const items = hasMore ? rawItems.slice(0, limit) : rawItems;
    const nextCursor =
      hasMore && items.length > 0
        ? encodeCursor({
            createdAt: items[items.length - 1].timestamp,
            id: items[items.length - 1].id,
          })
        : null;

    const payload = {
      logs: items,
      total,
      nextCursor,
    };

    return conditionalJsonResponse(req, payload, {
      etagPayload: { userId, ...payload },
    });
  },
  { routeLabel: "GET /api/audit" },
);

export const GET = withRateLimit(handler, {
  limit: 120,
  windowSeconds: 60,
  keyPrefix: "audit:list",
  fallbackStrategy: "fail-open",
});
