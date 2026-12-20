import { NextRequest, NextResponse } from "next/server";
import { authenticateUserOrToken } from "@/lib/auth/api-token";
import { withErrorHandler, AppError } from "@/lib/middleware/error-handler";
import { withRateLimit, TIERS } from "@/lib/middleware/rate-limit";
import { resolveRuleAnalyticsDateBounds } from "@/lib/analytics/rule-dismissal";
import { ANALYTICS_RANGES } from "@/lib/analytics/range";
import {
  buildSecretInventoryCsvRows,
  fetchSecretInventoryAnalytics,
  isValidSecretType,
} from "@/lib/analytics/secret-inventory";
import { toCsv } from "@/lib/utils/csv";

export const dynamic = "force-dynamic";

/**
 * GET /api/analytics/secrets (#3006)
 *
 * Aggregates secret findings by canonical secret type and provider across
 * repositories owned by the signed-in user, including period-over-period
 * trends, most affected repositories, and CSV export matching on-screen counts.
 */
async function getHandler(req: NextRequest) {
  const authRes = await authenticateUserOrToken(req, { requiredScopes: ["findings:read"] });
  if (!authRes.ok) {
    throw new AppError(authRes.message, authRes.status);
  }

  const { searchParams } = new URL(req.url);
  const rawRepositoryId = searchParams.get("repositoryId")?.trim();
  const repositoryId = rawRepositoryId && rawRepositoryId !== "all" ? rawRepositoryId : undefined;
  const rawProvider = searchParams.get("provider")?.trim();
  const provider = rawProvider && rawProvider !== "all" ? rawProvider : undefined;
  const rawSecretType = searchParams.get("secretType")?.trim().toLowerCase();
  const format = (searchParams.get("format") || "json").trim().toLowerCase();
  const rawDays = searchParams.get("days") ?? searchParams.get("range");
  const from = searchParams.get("from")?.trim() || undefined;
  const to = searchParams.get("to")?.trim() || undefined;

  if (format !== "json" && format !== "csv") {
    throw new AppError("Invalid 'format' query parameter; expected 'json' or 'csv'.", 400);
  }

  if (rawSecretType && !isValidSecretType(rawSecretType)) {
    throw new AppError("Invalid 'secretType' query parameter.", 400);
  }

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

  const payload = await fetchSecretInventoryAnalytics(authRes.userId, {
    repositoryId,
    provider,
    secretType: rawSecretType || undefined,
    days,
    from,
    to,
  });

  if (repositoryId && !payload.repositories.some((repo) => repo.id === repositoryId)) {
    throw new AppError("Repository not found or access denied.", 404);
  }

  if (format === "csv") {
    const csvBody = toCsv(buildSecretInventoryCsvRows(payload.inventory));
    return new NextResponse(csvBody, {
      status: 200,
      headers: {
        "Content-Type": "text/csv; charset=utf-8",
        "Content-Disposition": 'attachment; filename="secret-inventory-analytics.csv"',
        "Cache-Control": "private, no-store",
      },
    });
  }

  return NextResponse.json(payload, {
    headers: { "Cache-Control": "private, no-store" },
  });
}

export const GET = withRateLimit(
  withErrorHandler(getHandler, { routeLabel: "GET /api/analytics/secrets" }) as (
    req: NextRequest,
  ) => Promise<NextResponse>,
  { ...TIERS.STANDARD, keyPrefix: "analytics:secrets" },
);
