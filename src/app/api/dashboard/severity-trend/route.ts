import { NextRequest, NextResponse } from "next/server";
import { auth } from "@/auth";
import { withErrorHandler, AppError } from "@/lib/middleware/error-handler";
import { withRateLimit } from "@/lib/middleware/rate-limit";
import { parseAnalyticsRange } from "@/lib/analytics/range";
import { fetchSeverityTrend } from "@/lib/analytics/scan-history";
import { summarizeSeverityTrendVelocity } from "@/lib/analytics/risk-trend";
import { getSuppressedFingerprints } from "@/lib/triage/queries";
import { conditionalJsonResponse } from "@/lib/http/etag";

export const dynamic = "force-dynamic";

const getHandler = withErrorHandler(
  async function GET(req: NextRequest) {
    const session = await auth();
    if (!session?.user?.id) {
      throw new AppError("Unauthorized", 401);
    }

    const { searchParams } = new URL(req.url);
    const rangeDays = parseAnalyticsRange(searchParams.get("range"));
    const rawRepositoryId = searchParams.get("repositoryId")?.trim();
    const repositoryId = rawRepositoryId && rawRepositoryId !== "all" ? rawRepositoryId : undefined;

    const { fingerprints: suppressedFingerprints } = await getSuppressedFingerprints(
      session.user.id,
    );

    const severityTrend = await fetchSeverityTrend(
      session.user.id,
      rangeDays,
      repositoryId,
      suppressedFingerprints,
    );

    const payload = {
      rangeDays,
      repositoryId: repositoryId ?? "all",
      severityTrend,
    };

    const velocity = summarizeSeverityTrendVelocity(severityTrend);

    return conditionalJsonResponse(req, payload, {
      etagPayload: { userId: session.user.id, ...payload },
      headers: {
        "X-Trend-Daily-Avg": String(velocity.averageDailyFindings),
      },
    });
  },
  { routeLabel: "GET /api/dashboard/severity-trend" },
);

export const GET = withRateLimit(getHandler, {
  limit: 120,
  windowSeconds: 60,
  keyPrefix: "dashboard:severity-trend",
  fallbackStrategy: "fail-open",
});
