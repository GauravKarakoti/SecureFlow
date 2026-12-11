/**
 * GET /api/pull-requests/[id]/report — Download a PR Security & Audit PDF Report (#2654).
 *
 * Security controls:
 *  - Requires authenticated NextAuth session or API token with `reports:read` scope.
 *  - Enforces RBAC (`reports:read` & `findings:read`).
 *  - Scopes lookup strictly to pull requests in repositories owned by the authenticated user.
 *  - Decrypts stored encrypted fields and masks all secrets/snippets identically to the dashboard.
 *  - Generates the PDF binary server-side with zero external network calls.
 */

import { NextRequest } from "next/server";
import prisma from "@/lib/prisma";
import { authenticateUserOrToken } from "@/lib/auth/api-token";
import { can } from "@/lib/auth/permissions";
import { resolveUserWithOrgRole } from "@/lib/auth/org-role";
import { withErrorHandler, AppError } from "@/lib/middleware/error-handler";
import { validateRequest } from "@/lib/middleware/validate";
import { withRateLimit, TIERS } from "@/lib/middleware/rate-limit";
import { idParamsSchema } from "@/lib/validation/schemas";
import { decryptFinding } from "@/lib/security/finding-encryption";
import { getUserTriage, triageKey } from "@/lib/triage/queries";
import { SUPERSEDED_SUPPRESSION_STATUS } from "@/lib/scanner/pull-request-head";
import { exportResponse } from "@/lib/utils/export-response";
import {
  buildPrPdfReport,
  sanitizePrReportFilename,
  type PrReportFindingInput,
  type PrReportScanInput,
} from "@/lib/reports/pr-pdf-report";

export const dynamic = "force-dynamic";

function isScanGatePartial(gateConfig: unknown): boolean {
  if (!gateConfig || typeof gateConfig !== "object") return false;
  const gc = gateConfig as Record<string, unknown>;
  return (
    gc.isPartialScan === true || (Array.isArray(gc.skippedFiles) && gc.skippedFiles.length > 0)
  );
}

const getHandler = withErrorHandler(async function GET(
  req: NextRequest,
  context: { params: Promise<{ id: string }> },
) {
  const authRes = await authenticateUserOrToken(req, {
    requiredScopes: ["reports:read"],
  });
  if (!authRes.ok) {
    throw new AppError(authRes.message, authRes.status);
  }

  const validation = await validateRequest(req, { params: idParamsSchema }, context);
  if (!validation.ok) {
    return validation.response;
  }
  const { id } = validation.data.params;

  const effectiveUser = await resolveUserWithOrgRole(authRes.user);
  if (!can(effectiveUser, null, "reports:read") || !can(effectiveUser, null, "findings:read")) {
    throw new AppError("Forbidden: Your role does not allow downloading PR reports", 403);
  }

  const userId = authRes.userId;

  const pr = await prisma.pullRequest.findFirst({
    where: {
      id,
      repository: { userId },
    },
    include: {
      repository: {
        select: { id: true, fullName: true },
      },
      scans: {
        orderBy: { createdAt: "desc" },
        include: {
          findings: {
            orderBy: { createdAt: "desc" },
          },
        },
      },
    },
  });

  if (!pr) {
    throw new AppError("Pull request not found", 404);
  }

  const triage = await getUserTriage(userId);
  const { byKey } = triage;

  const scanInputs: PrReportScanInput[] = pr.scans.map((s: any) => {
    const activeFindings = (s.findings || []).filter(
      (f: any) => f.suppressionStatus !== SUPERSEDED_SUPPRESSION_STATUS,
    );
    return {
      id: s.id,
      headSha: s.headSha ?? null,
      riskScore: s.riskScore ?? 0,
      policyDecision: s.policyDecision ?? "REVIEW",
      createdAt: s.createdAt,
      isPartial: isScanGatePartial(s.gateConfig),
      findingsCount: activeFindings.length,
    };
  });

  const latestRawFindings = (pr.scans[0]?.findings || []).filter(
    (f: any) => f.suppressionStatus !== SUPERSEDED_SUPPRESSION_STATUS,
  );

  const findingInputs: PrReportFindingInput[] = latestRawFindings.map((rawFinding: any) => {
    const decrypted = decryptFinding(rawFinding);
    const triageEntry = byKey.get(triageKey(pr.repository.id, decrypted.fingerprint || ""));

    return {
      id: decrypted.id,
      type: decrypted.type,
      severity: decrypted.severity,
      fileLocation: decrypted.fileLocation,
      lineStart: decrypted.lineStart ?? null,
      lineEnd: decrypted.lineEnd ?? null,
      codeSnippet: decrypted.codeSnippet ?? null,
      explanation: decrypted.explanation ?? null,
      remediation: decrypted.remediation ?? null,
      cwe: decrypted.cwe ?? null,
      fingerprint: decrypted.fingerprint || "",
      triageStatus: triageEntry?.status ?? "OPEN",
      triageReason: triageEntry?.dismissalReason ?? null,
      triageNote: triageEntry?.note ?? null,
      triageExpiresAt: triageEntry?.expiresAt ?? null,
      suppressionStatus: decrypted.suppressionStatus ?? null,
    };
  });

  const { pdf, pageCount } = buildPrPdfReport({
    pullRequest: {
      id: pr.id,
      prNumber: pr.prNumber,
      title: pr.title,
      state: pr.state ?? "OPEN",
      status: pr.status,
      authorLogin: pr.authorLogin ?? null,
      repositoryFullName: pr.repository.fullName,
      createdAt: pr.createdAt,
    },
    scans: scanInputs,
    findings: findingInputs,
    generatedBy: effectiveUser?.email || effectiveUser?.name || null,
  });

  const filename = sanitizePrReportFilename(pr.repository.fullName, pr.prNumber);

  return exportResponse(new Uint8Array(pdf), {
    contentType: "application/pdf",
    filename,
    headers: {
      "X-Content-Type-Options": "nosniff",
      "X-Report-Pages": String(pageCount),
    },
  });
});

export const GET = withRateLimit(getHandler, {
  ...TIERS.ADMIN,
  keyPrefix: "pull-requests:report",
}) as typeof getHandler;
