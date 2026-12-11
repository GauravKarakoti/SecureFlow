import { NextRequest, NextResponse } from "next/server";
import { authenticateUserOrToken } from "@/lib/auth/api-token";
import { withRateLimit, TIERS } from "@/lib/middleware/rate-limit";
import { withErrorHandler, AppError } from "@/lib/middleware/error-handler";
import { validateRequest } from "@/lib/middleware/validate";
import { policyEffectivenessQuerySchema } from "@/lib/validation/schemas";
import { fetchPolicyEffectivenessData } from "@/lib/policies/effectiveness";
import { scoreRulePrecision, type TriageVerdictRecord } from "@/lib/triage/precision-scorer";
import { conditionalJsonResponse } from "@/lib/http/etag";

/**
 * GET: Retrieve policy effectiveness metrics for the signed-in user/token.
 * Query params:
 *   - days: number of days in evaluation window (7, 30, 90; defaults to 30)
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
  const verdictRecords: TriageVerdictRecord[] = Array.isArray(
    (
      summary as {
        policies?: Array<{
          policyId?: string;
          policyName?: string;
          falsePositives?: number;
          truePositives?: number;
        }>;
      }
    ).policies,
  )
    ? (
        summary as {
          policies: Array<{
            policyId?: string;
            policyName?: string;
            falsePositives?: number;
            truePositives?: number;
          }>;
        }
      ).policies.flatMap((p) => {
        const ruleId = p.policyId ?? p.policyName ?? "unknown";
        const tp = Math.max(0, Math.min(50, Number(p.truePositives ?? 0)));
        const fp = Math.max(0, Math.min(50, Number(p.falsePositives ?? 0)));
        return [
          ...Array.from({ length: tp }, () => ({
            ruleId,
            ruleName: p.policyName,
            status: "FIXED",
          })),
          ...Array.from({ length: fp }, () => ({
            ruleId,
            ruleName: p.policyName,
            status: "FALSE_POSITIVE",
          })),
        ];
      })
    : [];

  const payload = {
    ...summary,
    precisionDiagnostics: scoreRulePrecision(verdictRecords),
  };

  return conditionalJsonResponse(req, payload, {
    etagPayload: { userId: authRes.userId, payload },
  });
}

export const GET = withRateLimit(
  withErrorHandler(getHandler) as (req: NextRequest) => Promise<NextResponse>,
  { ...TIERS.STANDARD, keyPrefix: "policies:effectiveness" },
);
