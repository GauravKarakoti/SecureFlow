/**
 * GET  /api/integrations/teamwork-graph — Query Teamwork Graph context + repository findings
 * POST /api/integrations/teamwork-graph — Push structured SecureFlow finding context nodes/edges
 *
 * Implements Issue #2215.
 */

import { NextRequest, NextResponse } from "next/server";
import prisma from "@/lib/prisma";
import { authenticateUserOrToken } from "@/lib/auth/api-token";
import { withErrorHandler, AppError } from "@/lib/middleware/error-handler";
import { withRateLimit, TIERS } from "@/lib/middleware/rate-limit";
import { decryptFindings } from "@/lib/security/finding-encryption";
import {
  buildTeamworkGraphSyncPayload,
  evaluateTeamworkGraphRisk,
  fetchTeamworkGraphContext,
  pushTeamworkGraphContext,
  type SecurityFindingSummary,
} from "@/lib/integrations/teamwork-graph";

export const dynamic = "force-dynamic";
const NO_STORE = { "Cache-Control": "no-store" } as const;

interface RawFindingRecord {
  [key: string]: unknown;
  id: string;
  type: string;
  severity: string;
  fileLocation: string;
  lineStart?: number | null;
  lineEnd?: number | null;
  codeSnippet?: string | null;
  explanation?: string | null;
  remediation?: string | null;
  issueUrl?: string | null;
  encryptionKeyId?: string | null;
  createdAt?: Date | string;
  scanResult?: {
    pullRequest?: {
      repository?: {
        fullName?: string;
      };
    };
  };
}

async function loadScopedFindings({
  userId,
  repositoryId,
  findingIds,
}: {
  userId: string;
  repositoryId?: string;
  findingIds?: string[];
}): Promise<SecurityFindingSummary[]> {
  const rows = await prisma.finding.findMany({
    where: {
      ...(findingIds && findingIds.length > 0 ? { id: { in: findingIds } } : {}),
      scanResult: {
        pullRequest: {
          repository: {
            userId,
            ...(repositoryId ? { id: repositoryId } : {}),
          },
        },
      },
    },
    orderBy: [{ createdAt: "desc" }, { id: "desc" }],
    take: 25,
    include: {
      scanResult: {
        include: {
          pullRequest: {
            include: {
              repository: {
                select: { fullName: true },
              },
            },
          },
        },
      },
    },
  });

  const decrypted = decryptFindings(rows as RawFindingRecord[]);
  return decrypted.map((f) => ({
    id: f.id,
    type: String(f.type),
    severity: String(f.severity),
    fileLocation: f.fileLocation,
    lineStart: f.lineStart ?? null,
    lineEnd: f.lineEnd ?? null,
    explanation: f.explanation ?? null,
    remediation: f.remediation ?? null,
    issueUrl: f.issueUrl ?? null,
    repositoryFullName: f.scanResult?.pullRequest?.repository?.fullName ?? null,
    createdAt: f.createdAt,
  }));
}

const getHandler = withErrorHandler(
  async function GET(req: NextRequest) {
    const authRes = await authenticateUserOrToken(req, { requiredScopes: ["findings:read"] });
    if (!authRes.ok) {
      throw new AppError(authRes.message, authRes.status);
    }

    const { searchParams } = new URL(req.url);
    const issueKey = searchParams.get("issueKey")?.trim() || undefined;
    const issueId = searchParams.get("issueId")?.trim() || undefined;
    const entityAri = searchParams.get("entityAri")?.trim() || undefined;
    const pageId = searchParams.get("pageId")?.trim() || undefined;
    const repositoryId = searchParams.get("repositoryId")?.trim() || undefined;
    const target =
      searchParams.get("target")?.trim() || issueKey || entityAri || pageId || repositoryId || "";

    const findings = await loadScopedFindings({
      userId: authRes.userId,
      repositoryId,
    });

    const graphContext = await fetchTeamworkGraphContext({
      entityRef: target,
      issueKey,
      issueId,
      entityAri,
      pageId,
    });

    const recommendation = evaluateTeamworkGraphRisk({
      target: target || "workspace",
      graphContext,
      findings,
    });

    return NextResponse.json(
      {
        ok: true,
        target,
        findings,
        teamworkGraph: graphContext,
        recommendation,
      },
      { headers: NO_STORE },
    );
  },
  { routeLabel: "GET /api/integrations/teamwork-graph" },
);

const postHandler = withErrorHandler(
  async function POST(req: NextRequest) {
    const authRes = await authenticateUserOrToken(req, { requiredScopes: ["scans:write"] });
    if (!authRes.ok) {
      throw new AppError(authRes.message, authRes.status);
    }

    let body: {
      repositoryId?: string;
      findingIds?: string[];
      issueKey?: string;
      issueId?: string;
      entityAri?: string;
      target?: string;
    };
    try {
      body = (await req.json()) as typeof body;
    } catch {
      throw new AppError("Request body must be valid JSON", 400);
    }

    if (
      body.findingIds !== undefined &&
      (!Array.isArray(body.findingIds) || !body.findingIds.every((id) => typeof id === "string"))
    ) {
      throw new AppError("findingIds must be an array of finding ID strings", 400);
    }

    const target =
      body.target?.trim() || body.issueKey?.trim() || body.repositoryId?.trim() || "secureflow";
    const findings = await loadScopedFindings({
      userId: authRes.userId,
      repositoryId: body.repositoryId?.trim(),
      findingIds: body.findingIds,
    });

    const graphContext = await fetchTeamworkGraphContext({
      entityRef: target,
      issueKey: body.issueKey?.trim(),
      issueId: body.issueId?.trim(),
      entityAri: body.entityAri?.trim(),
    });

    const evaluation = evaluateTeamworkGraphRisk({
      target,
      graphContext,
      findings,
    });

    const syncPayload = buildTeamworkGraphSyncPayload({
      entityRef: target,
      issueKey: body.issueKey?.trim(),
      findings,
      evaluation,
      baseUrl: process.env.NEXT_PUBLIC_APP_URL || "https://secure-flow-six.vercel.app",
    });

    const pushResult = await pushTeamworkGraphContext(syncPayload);

    const status =
      pushResult.status === "rate_limited"
        ? 429
        : pushResult.status === "permission_denied"
          ? 403
          : 200;

    return NextResponse.json(
      {
        ok: pushResult.ok,
        target,
        syncPayload,
        pushResult,
        recommendation: evaluation,
      },
      {
        status,
        headers:
          pushResult.status === "rate_limited" && pushResult.retryAfterSeconds
            ? { ...NO_STORE, "Retry-After": String(pushResult.retryAfterSeconds) }
            : NO_STORE,
      },
    );
  },
  { routeLabel: "POST /api/integrations/teamwork-graph" },
);

export const GET = withRateLimit(getHandler, {
  ...TIERS.STANDARD,
  keyPrefix: "integrations:twg:get",
});

export const POST = withRateLimit(postHandler, {
  ...TIERS.SCAN,
  keyPrefix: "integrations:twg:post",
});
