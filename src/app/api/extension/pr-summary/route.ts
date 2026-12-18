import { NextRequest, NextResponse } from "next/server";
import prisma from "@/lib/prisma";
import { authenticateUserOrToken } from "@/lib/auth/api-token";
import { SEVERITY_ORDER, type Severity } from "@/lib/severity";

export const dynamic = "force-dynamic";

const NO_STORE_HEADERS = {
  "Cache-Control": "no-store",
  "Access-Control-Allow-Methods": "GET, OPTIONS",
  "Access-Control-Allow-Headers": "Authorization, Content-Type",
} as const;

function buildCorsHeaders(req: NextRequest): Record<string, string> {
  const origin = req.headers.get("origin") || "";
  const isAllowedOrigin =
    origin.startsWith("chrome-extension://") ||
    origin.startsWith("moz-extension://") ||
    origin.startsWith("safari-web-extension://") ||
    origin === "https://github.com";
  return {
    ...NO_STORE_HEADERS,
    ...(isAllowedOrigin ? { "Access-Control-Allow-Origin": origin, Vary: "Origin" } : {}),
  };
}

export async function OPTIONS(req: NextRequest) {
  return new NextResponse(null, {
    status: 204,
    headers: buildCorsHeaders(req),
  });
}

function getAppBaseUrl(req: NextRequest): string {
  const configured = (process.env.NEXT_PUBLIC_APP_URL || process.env.NEXTAUTH_URL || "").trim();
  if (configured) {
    return configured.replace(/\/+$/, "");
  }
  return req.nextUrl.origin.replace(/\/+$/, "");
}

function severityRank(severity: string): number {
  const idx = SEVERITY_ORDER.indexOf(severity.toUpperCase() as Severity);
  return idx >= 0 ? idx : SEVERITY_ORDER.length;
}

/**
 * GET /api/extension/pr-summary?repository=owner/repo&pr=123
 *
 * Scoped (`scans:read`) endpoint for the SecureFlow browser extension (#2843).
 * Returns verdict, severity counts, top three finding metadata entries (never code snippets),
 * and a Mission Control link ONLY for connected repositories owned by the token holder.
 */
export async function GET(req: NextRequest) {
  const corsHeaders = buildCorsHeaders(req);

  const authRes = await authenticateUserOrToken(req, { requiredScopes: ["scans:read"] });
  if (!authRes.ok) {
    return NextResponse.json(
      {
        error:
          authRes.status === 401
            ? "Invalid or expired API token."
            : authRes.message || "API token lacks required scans:read scope.",
        code: authRes.status === 401 ? "INVALID_OR_EXPIRED_TOKEN" : "INSUFFICIENT_SCOPE",
      },
      { status: authRes.status, headers: corsHeaders },
    );
  }

  const repositoryParam = (req.nextUrl.searchParams.get("repository") || "").trim();
  const prParam = (req.nextUrl.searchParams.get("pr") || "").trim();
  const prNumber = Number(prParam);

  if (
    !/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repositoryParam) ||
    !Number.isInteger(prNumber) ||
    prNumber <= 0
  ) {
    return NextResponse.json(
      {
        error: "Query parameters 'repository' (owner/repo) and positive integer 'pr' are required.",
      },
      { status: 400, headers: corsHeaders },
    );
  }

  // Verify the repository is actively connected for this authenticated user
  const repo = await prisma.repository.findFirst({
    where: {
      userId: authRes.userId,
      isActive: true,
      fullName: { equals: repositoryParam, mode: "insensitive" },
    },
    select: {
      id: true,
      fullName: true,
    },
  });

  if (!repo) {
    return NextResponse.json(
      {
        connected: false,
        repository: repositoryParam,
        prNumber,
        error: "Repository is not connected to your SecureFlow account.",
      },
      { status: 404, headers: corsHeaders },
    );
  }

  const pullRequest = await prisma.pullRequest.findFirst({
    where: {
      repositoryId: repo.id,
      prNumber,
    },
    select: {
      id: true,
      prNumber: true,
      title: true,
      status: true,
      scans: {
        where: { archivedAt: null },
        orderBy: { createdAt: "desc" },
        take: 1,
        select: {
          id: true,
          riskScore: true,
          policyDecision: true,
          completedAt: true,
          createdAt: true,
          findings: {
            select: {
              id: true,
              type: true,
              severity: true,
              fileLocation: true,
              lineStart: true,
              lineEnd: true,
            },
          },
        },
      },
    },
  });

  const baseUrl = getAppBaseUrl(req);
  const missionControlUrl = `${baseUrl}/dashboard?repository=${encodeURIComponent(repo.fullName)}&pr=${prNumber}`;

  if (!pullRequest || pullRequest.scans.length === 0) {
    return NextResponse.json(
      {
        connected: true,
        scanned: false,
        repository: repo.fullName,
        prNumber,
        verdict: "PENDING",
        status: pullRequest?.status ?? "REVIEW_REQUIRED",
        riskScore: 0,
        severityCounts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
        totalFindings: 0,
        topFindings: [],
        missionControlUrl,
      },
      { status: 200, headers: corsHeaders },
    );
  }

  const latestScan = pullRequest.scans[0]!;
  const severityCounts: Record<Severity, number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
    INFO: 0,
  };

  for (const f of latestScan.findings) {
    const sev = String(f.severity || "INFO").toUpperCase() as Severity;
    if (sev in severityCounts) {
      severityCounts[sev]++;
    }
  }

  const topFindings = [...latestScan.findings]
    .sort((a, b) => severityRank(a.severity) - severityRank(b.severity))
    .slice(0, 3)
    .map((f) => ({
      id: f.id,
      type: f.type,
      severity: String(f.severity || "INFO").toUpperCase(),
      fileLocation: f.fileLocation,
      lineStart: f.lineStart ?? null,
      lineEnd: f.lineEnd ?? null,
      // Explicitly omit codeSnippet / explanation to ensure zero code content is sent
    }));

  return NextResponse.json(
    {
      connected: true,
      scanned: true,
      repository: repo.fullName,
      prNumber,
      verdict: latestScan.policyDecision,
      status: pullRequest.status,
      riskScore: latestScan.riskScore,
      scannedAt: (latestScan.completedAt ?? latestScan.createdAt).toISOString(),
      severityCounts,
      totalFindings: latestScan.findings.length,
      topFindings,
      missionControlUrl,
    },
    { status: 200, headers: corsHeaders },
  );
}
