import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { App } from "octokit";
import { auth } from "@/auth";
import prisma from "@/lib/prisma";
import { getGitHubAppCredentials } from "@/lib/github/app-auth";
import { withErrorHandler, AppError } from "@/lib/middleware/error-handler";
import { executeBaselineScan } from "@/lib/baseline/baseline-scanner";
import {
  checkAndConsumeBaselineRerunRateLimit,
  resolveBaselineRerunMaxPerHour,
} from "@/lib/baseline/rate-limit";
import { buildRateLimitHeaders } from "@/lib/middleware/rate-limit";

const rerunSchema = z.object({
  repositoryId: z.string().min(1),
  defaultBranch: z.string().min(1).max(200).optional(),
});

async function resolveRepoOctokit(
  fullName: string,
): Promise<{ client?: any; defaultBranch?: string }> {
  try {
    const { appId, privateKey, Octokit: customOctokit } = getGitHubAppCredentials();
    const appClient = new App({
      appId,
      privateKey,
      ...(customOctokit ? { Octokit: customOctokit } : {}),
    });
    const [owner, repo] = fullName.split("/");
    if (!owner || !repo) return {};
    const { data: installation } = await appClient.octokit.rest.apps.getRepoInstallation({
      owner,
      repo,
    });
    const client = await appClient.getInstallationOctokit(installation.id);
    const { data: repoMeta } = await client.rest.repos.get({ owner, repo });
    return {
      client,
      defaultBranch: repoMeta?.default_branch || "main",
    };
  } catch {
    return {};
  }
}

export const POST = withErrorHandler(async function POST(req: NextRequest) {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) {
    throw new AppError("Unauthorized", 401);
  }

  let body: unknown;
  try {
    body = await req.json();
  } catch {
    throw new AppError("Invalid JSON request body", 400);
  }

  const parsed = rerunSchema.safeParse(body);
  if (!parsed.success) {
    throw new AppError("Invalid baseline rerun request", 400);
  }

  const repo = await prisma.repository.findFirst({
    where: { id: parsed.data.repositoryId, userId },
    select: { id: true, fullName: true },
  });

  if (!repo) {
    throw new AppError("Repository not found or access denied", 404);
  }

  const rateLimit = await checkAndConsumeBaselineRerunRateLimit(repo.id);
  const hourlyLimit = resolveBaselineRerunMaxPerHour();
  const rateLimitHeaders = buildRateLimitHeaders({
    allowed: rateLimit.allowed,
    limit: hourlyLimit,
    remaining: Math.max(0, rateLimit.remainingInHour ?? (rateLimit.allowed ? hourlyLimit - 1 : 0)),
    resetAt: Date.now() + (rateLimit.retryAfterSeconds ?? 3600) * 1000,
    degraded: false,
  });

  if (!rateLimit.allowed) {
    return NextResponse.json(
      {
        ok: false,
        error: rateLimit.reason || "Baseline scan rate limit exceeded for this repository.",
        retryAfterSeconds: rateLimit.retryAfterSeconds ?? 60,
      },
      {
        status: 429,
        headers: {
          ...rateLimitHeaders,
          "Retry-After": String(rateLimit.retryAfterSeconds ?? 60),
        },
      },
    );
  }

  const resolved = await resolveRepoOctokit(repo.fullName);
  const result = await executeBaselineScan({
    repositoryId: repo.id,
    repositoryFullName: repo.fullName,
    defaultBranch: parsed.data.defaultBranch || resolved.defaultBranch || "main",
    client: resolved.client,
    force: true,
  });

  return NextResponse.json(
    {
      ok: true,
      scanResultId: result.scanResultId,
      status: result.status,
      scannedFiles: result.scannedFiles,
      findingsFound: result.findingsFound,
    },
    { headers: rateLimitHeaders },
  );
});
