/**
 * POST /api/findings — Enqueue an async vulnerability scan.
 *
 * Accepts scan parameters and enqueues a background job instead of
 * running the scan synchronously. Returns immediately with a job ID
 * that can be polled via /api/findings/status/[jobId].
 *
 * This prevents HTTP gateway timeouts (504) on large repositories
 * by offloading the scan to a Redis-backed BullMQ worker pool.
 *
 * The route requires a session and a repository the session user owns (#748).
 * Before that it was anonymous, and `repositoryFullName`, `prNumber`,
 * `repositoryId` and `userId` all came from the request body — enough for an
 * unauthenticated caller to make the GitHub App post a check run and a comment
 * on any pull request in any installation, and to choose whose id appeared on
 * the resulting audit row.
 */

import { NextRequest, NextResponse } from "next/server";
import { auth } from "@/auth";
import { authenticateUserOrToken } from "@/lib/auth/api-token";
import prisma from "@/lib/prisma";
import { withErrorHandler, AppError } from "@/lib/middleware/error-handler";
import { validateRequest } from "@/lib/middleware/validate";
import { findingsListQuerySchema } from "@/lib/validation/schemas";
import { withRateLimit } from "@/lib/middleware/rate-limit";
import { enqueueScan } from "@/lib/queue/scanQueue";
import {
  buildScanJobData,
  loadActivePoliciesForUser,
  loadOwnedRepository,
  scanRequestSchema,
} from "@/lib/findings/scan-authorization";

import { decodeCursor, encodeCursor, buildCursorWhere } from "@/lib/pagination/cursor";
import { decryptFindings } from "@/lib/security/finding-encryption";
import { DEFAULT_CONFIDENCE, normalizeConfidence } from "@/lib/confidence";
import { SUPERSEDED_SUPPRESSION_STATUS } from "@/lib/scanner/pull-request-head";
import { extractPresetFromComplianceTags } from "@/lib/policies/presets";
import { withIdempotencyResponse } from "@/lib/idempotency/idempotency-store";
import { conditionalJsonResponse } from "@/lib/http/etag";
import { buildCategoryWhereClause, parseCategoryFilter } from "@/lib/findings/query";
import { resolveFindingCategories } from "@/lib/owasp";
import { resolveFindingRiskAssessment } from "@/lib/scanner/finding-risk-score";

/** Never cached: a POST result, and a per-user job handle. */
const NO_STORE = { "Cache-Control": "no-store" } as const;

const handler = withErrorHandler(async function POST(req: NextRequest) {
  const authRes = await authenticateUserOrToken(req, { requiredScopes: ["scans:write"] });
  if (!authRes.ok) {
    throw new AppError(authRes.message, authRes.status);
  }
  const userId = authRes.userId;

  const validation = await validateRequest(req, { body: scanRequestSchema }, undefined, NO_STORE);
  if (!validation.ok) {
    return validation.response;
  }
  const parsedData = validation.data.body;

  return withIdempotencyResponse(
    req,
    {
      userId,
      scope: "POST:/api/findings",
      body: parsedData,
      headers: NO_STORE,
    },
    async () => {
      // Scoped to the session user, so a repository belonging to someone else is
      // indistinguishable from one that does not exist — the same shape as
      // `setFindingStatus`. Everything the scan aims at GitHub is read off this row
      // rather than off the request.
      const repository = await loadOwnedRepository(
        prisma.repository as never,
        parsedData.repositoryId,
        userId,
      );

      if (!repository) {
        throw new AppError("Repository not found", 404);
      }

      // Derive effective active policies from trusted database state (#1)
      const activePolicies = await loadActivePoliciesForUser(prisma as never, userId);

      const { jobId, scanJobId } = await enqueueScan(
        buildScanJobData({ body: parsedData, repository, userId, activePolicies }),
      );

      return {
        status: 202,
        body: {
          status: "queued",
          jobId,
          scanJobId,
          message: "Scan job enqueued successfully",
          pollingUrl: `/api/findings/status/${scanJobId}`,
        },
      };
    },
  );
});

export const POST = withRateLimit(handler, {
  limit: 10,
  windowSeconds: 60,
  keyPrefix: "findings:create",
  fallbackStrategy: "fail-closed",
});

const getHandler = withErrorHandler(
  async function GET(req: NextRequest) {
    const authRes = await authenticateUserOrToken(req, { requiredScopes: ["findings:read"] });
    if (!authRes.ok) {
      throw new AppError(authRes.message, authRes.status);
    }
    const userId = authRes.userId;

    const queryValidation = await validateRequest(req, { query: findingsListQuerySchema });
    if (!queryValidation.ok) {
      return queryValidation.response;
    }

    const {
      limit = 20,
      cursor = null,
      severity,
      confidence,
      type,
      category,
      cwe,
      owasp,
      repositoryId,
      tag: rawTag,
      tab,
      source,
    } = queryValidation.data.query;
    const requestedCategories = parseCategoryFilter(
      [category, cwe, owasp].filter((v): v is string => Boolean(v)),
    );
    const categoryWhere = buildCategoryWhereClause(requestedCategories);
    const rawTab = (tab || source)?.trim().toLowerCase().replace(/-/g, "_");

    const decodedCursor = decodeCursor(cursor);

    const tagWhere: Record<string, unknown> = {};
    if (rawTag) {
      tagWhere.tag = rawTag;
    } else if (rawTab === "baseline") {
      tagWhere.tag = "BASELINE";
    } else if (rawTab === "post_merge") {
      tagWhere.tag = "POST_MERGE";
    } else if (rawTab === "prs" || rawTab === "pr") {
      tagWhere.OR = [{ tag: null }, { tag: { notIn: ["BASELINE", "POST_MERGE"] } }];
    }

    const baseAnd: Record<string, unknown>[] = [];
    if (categoryWhere) {
      baseAnd.push(categoryWhere);
    }

    const baseWhere: any = {
      scanResult: {
        pullRequest: {
          repository: {
            userId,
            ...(repositoryId ? { id: repositoryId } : {}),
          },
        },
      },
      NOT: { suppressionStatus: SUPERSEDED_SUPPRESSION_STATUS },
      ...(severity ? { severity } : {}),
      ...(confidence ? { confidence } : {}),
      ...(type ? { type } : {}),
      ...tagWhere,
      ...(baseAnd.length > 0 ? { AND: baseAnd } : {}),
    };

    const where: any = {
      ...baseWhere,
      ...buildCursorWhere(decodedCursor, "createdAt"),
    };

    const [rawItems, total] = await Promise.all([
      prisma.finding.findMany({
        where,
        orderBy: [{ createdAt: "desc" }, { id: "desc" }],
        take: limit + 1,
        include: {
          scanResult: {
            include: {
              pullRequest: {
                include: {
                  repository: true,
                },
              },
            },
          },
        },
      }),
      prisma.finding.count({ where: baseWhere }),
    ]);

    const hasMore = rawItems.length > limit;
    const items = hasMore ? rawItems.slice(0, limit) : rawItems;
    const nextCursor = hasMore && items.length > 0 ? encodeCursor(items[items.length - 1]) : null;

    const findings = decryptFindings(items).map((f: any) => {
      const preset = extractPresetFromComplianceTags(f.complianceTags);
      const { cwe: resolvedCwe, owaspCategory: resolvedOwasp } = resolveFindingCategories({
        cwe: f.cwe,
        owaspCategory: f.owaspCategory,
        type: f.type,
        explanation: f.explanation,
        codeSnippet: f.codeSnippet,
        fileLocation: f.fileLocation,
        complianceTags: f.complianceTags,
      });
      const risk = resolveFindingRiskAssessment({
        type: f.type,
        severity: f.severity,
        fileLocation: f.fileLocation,
        lineStart: f.lineStart,
        codeSnippet: f.codeSnippet,
        explanation: f.explanation,
        complianceTags: f.complianceTags,
        isShadow: f.isShadow,
      });
      return {
        id: f.id,
        type: f.type,
        severity: f.severity,
        riskScore: risk.score,
        riskSignals: risk.signals,
        cwe: resolvedCwe,
        owaspCategory: resolvedOwasp,
        confidence: normalizeConfidence(f.confidence, DEFAULT_CONFIDENCE),
        confidenceReason: f.confidenceReason ?? null,
        fileLocation: f.fileLocation,
        lineStart: f.lineStart ?? null,
        lineEnd: f.lineEnd ?? null,
        codeSnippet: f.codeSnippet ?? null,
        explanation: f.explanation ?? null,
        remediation: f.remediation ?? null,
        promptInjectionSuspected: Boolean(f.promptInjectionSuspected),
        fingerprint: f.fingerprint,
        complianceTags: Array.isArray(f.complianceTags) ? f.complianceTags : [],
        presetId: preset?.presetId ?? null,
        presetName: preset?.presetName ?? null,
        createdAt: f.createdAt,
        repositoryId: f.scanResult?.pullRequest?.repositoryId,
        repositoryFullName: f.scanResult?.pullRequest?.repository?.fullName ?? "",
        pullRequestNumber: f.scanResult?.pullRequest?.prNumber,
        tag: f.tag ?? (f.isBaseline ? "BASELINE" : null),
        source:
          f.source ??
          (f.isBaseline || f.tag === "BASELINE"
            ? "BASELINE"
            : f.tag === "POST_MERGE"
              ? "POST_MERGE"
              : "PR"),
        isBaseline: Boolean(f.isBaseline || f.tag === "BASELINE" || f.source === "BASELINE"),
        isPostMerge: f.tag === "POST_MERGE" || f.source === "POST_MERGE",
        isShadow: Boolean(f.isShadow),
        shadowPolicyId: f.shadowPolicyId ?? null,
        shadowPolicyName: f.shadowPolicyName ?? null,
      };
    });

    const payload = {
      findings,
      total,
      nextCursor,
    };

    return conditionalJsonResponse(req, payload, {
      etagPayload: { userId, ...payload },
    });
  },
  { routeLabel: "GET /api/findings" },
);

export const GET = withRateLimit(getHandler, {
  limit: 120,
  windowSeconds: 60,
  keyPrefix: "findings:list",
  fallbackStrategy: "fail-open",
});

export const dynamic = "force-dynamic";
