import { NextRequest, NextResponse } from "next/server";
import { authenticateUserOrToken } from "@/lib/auth/api-token";
import { withErrorHandler, AppError } from "@/lib/middleware/error-handler";
import { withRateLimit, TIERS } from "@/lib/middleware/rate-limit";
import {
  fetchRuleDismissalAnalytics,
  resolveRuleAnalyticsDateBounds,
} from "@/lib/analytics/rule-dismissal";
import { ANALYTICS_RANGES } from "@/lib/analytics/range";

export const dynamic = "force-dynamic";

/**
 * GET /api/analytics/rules (#2921)
 *
 * Returns per-rule dismissal rates (total, dismissed as false positive,
 * confirmed or fixed, low-confidence flag) scoped strictly to the signed-in
 * user's owned repositories, with repository and date filters.
 */
async function getHandler(req: NextRequest) {
  const authRes = await authenticateUserOrToken(req, { requiredScopes: ["policies:read"] });
  if (!authRes.ok) {
    throw new AppError(authRes.message, authRes.status);
  }

  const { searchParams } = new URL(req.url);
  const rawRepositoryId = searchParams.get("repositoryId")?.trim();
  const repositoryId = rawRepositoryId && rawRepositoryId !== "all" ? rawRepositoryId : undefined;
  const rawDays = searchParams.get("days") ?? searchParams.get("range");
  const from = searchParams.get("from")?.trim() || undefined;
  const to = searchParams.get("to")?.trim() || undefined;

  let days: number | undefined;
  if (rawDays !== null && rawDays.trim() !== "") {
    const parsedDays = Number(rawDays);
    if (
      !Number.isInteger(parsedDays) ||
      !ANALYTICS_RANGES.includes(parsedDays as (typeof ANALYTICS_RANGES)[number])
    ) {
      throw new AppError("Invalid 'days' query parameter; expected 7, 30, or 90.", 400);
    }
    days = parsedDays;
  }

  const dateValidation = resolveRuleAnalyticsDateBounds({ days, from, to });
  if (!dateValidation.valid) {
    throw new AppError(dateValidation.error || "Invalid date filter.", 400);
  }

  const payload = await fetchRuleDismissalAnalytics(authRes.userId, {
    repositoryId,
    days,
    from,
    to,
  });

  if (repositoryId && !payload.repositories.some((repo) => repo.id === repositoryId)) {
    throw new AppError("Repository not found or access denied.", 404);
  }

  return NextResponse.json(payload, {
    headers: { "Cache-Control": "private, no-store" },
  });
}

export const GET = withRateLimit(
  withErrorHandler(getHandler, { routeLabel: "GET /api/analytics/rules" }) as (
    req: NextRequest,
  ) => Promise<NextResponse>,
  { ...TIERS.STANDARD, keyPrefix: "analytics:rules" },
);
