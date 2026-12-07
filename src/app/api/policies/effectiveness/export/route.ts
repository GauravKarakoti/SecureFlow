import { NextRequest, NextResponse } from "next/server";
import { authenticateUserOrToken } from "@/lib/auth/api-token";
import { withRateLimit, TIERS } from "@/lib/middleware/rate-limit";
import { withErrorHandler, AppError } from "@/lib/middleware/error-handler";
import { validateRequest } from "@/lib/middleware/validate";
import { policyEffectivenessQuerySchema } from "@/lib/validation/schemas";
import {
  fetchPolicyEffectivenessData,
  exportPolicyMetricsToCSV,
} from "@/lib/policies/effectiveness";

/**
 * GET: Export policy effectiveness report as CSV with formula-injection protection (#2019).
 * Query params:
 *   - days: evaluation period in days (defaults to 30)
 */
async function getHandler(req: NextRequest) {
  const authRes = await authenticateUserOrToken(req, { requiredScopes: ["policies:read"] });
  if (!authRes.ok) {
    throw new AppError(authRes.message, authRes.status);
  }

  const validation = await validateRequest(req, { query: policyEffectivenessQuerySchema });
  if (!validation.ok) {
    return validation.response;
  }
  const days = validation.data.query.days ?? 30;

  const summary = await fetchPolicyEffectivenessData(authRes.userId, days);
  const csv = exportPolicyMetricsToCSV(summary);

  return new NextResponse(csv, {
    status: 200,
    headers: {
      "Content-Type": "text/csv; charset=utf-8",
      "Content-Disposition": `attachment; filename="policy-effectiveness-report-${days}d.csv"`,
      "Cache-Control": "no-store",
    },
  });
}

export const GET = withRateLimit(
  withErrorHandler(getHandler) as (req: NextRequest) => Promise<NextResponse>,
  { ...TIERS.STANDARD, keyPrefix: "policies:effectiveness:export" },
);
