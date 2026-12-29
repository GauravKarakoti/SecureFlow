import { NextRequest, NextResponse } from "next/server";
import { App } from "octokit";
import { auth } from "@/auth";
import prisma from "@/lib/prisma";
import { withErrorHandler, AppError } from "@/lib/middleware/error-handler";
import { withRateLimit } from "@/lib/middleware/rate-limit";
import { can } from "@/lib/auth/permissions";
import { resolveUserWithOrgRole } from "@/lib/auth/org-role";
import { getGitHubAppCredentials } from "@/lib/github/app-auth";
import { decryptFinding } from "@/lib/security/finding-encryption";
import { selectAutofixCodemod } from "@/lib/remediation/autofix-codemods";
import {
  AUTOFIX_PR_CREATED_ACTION,
  AUTOFIX_PR_FAILED_ACTION,
  runDeterministicAutofixPr,
} from "@/lib/remediation/autofix-pr-orchestrator";

const getHandler = withErrorHandler(async function GET(
  _req: NextRequest,
  { params }: { params: Promise<{ id: string }> },
) {
  const session = await auth();
  if (!session?.user?.id) {
    throw new AppError("Unauthorized", 401);
  }

  const { id } = await params;
  const rawFinding = await prisma.finding.findFirst({
    where: {
      id,
      scanResult: { pullRequest: { repository: { userId: session.user.id } } },
    },
    include: {
      remediationPatch: { select: { status: true, patchDiff: true, updatedAt: true } },
      scanResult: {
        select: {
          pullRequest: { select: { repository: { select: { id: true, fullName: true } } } },
        },
      },
    },
  });

  if (!rawFinding) {
    throw new AppError("Finding not found", 404);
  }

  const decrypted = decryptFinding(rawFinding) as typeof rawFinding & {
    explanation?: string | null;
  };
  const codemodId = selectAutofixCodemod({
    type: decrypted.type,
    cwe: decrypted.cwe,
    fileLocation: decrypted.fileLocation,
    lineStart: decrypted.lineStart,
    codeSnippet: decrypted.codeSnippet,
    explanation: decrypted.explanation,
    complianceTags: decrypted.complianceTags,
  });

  const logs = await prisma.auditLog.findMany({
    where: {
      resource: `finding:${decrypted.id}`,
      action: { in: [AUTOFIX_PR_CREATED_ACTION, AUTOFIX_PR_FAILED_ACTION] },
    },
    orderBy: { timestamp: "desc" },
    take: 5,
  });

  const latest = logs[0] ?? null;

  return NextResponse.json(
    {
      findingId: decrypted.id,
      supportedCodemodId: codemodId,
      patchStatus: decrypted.remediationPatch?.status ?? null,
      latestEvent: latest
        ? {
            action: latest.action,
            timestamp: latest.timestamp,
            metadata: latest.metadata,
          }
        : null,
    },
    { status: 200, headers: { "Cache-Control": "private, no-store" } },
  );
});

const postHandler = withErrorHandler(async function POST(
  req: NextRequest,
  { params }: { params: Promise<{ id: string }> },
) {
  const session = await auth();
  if (!session?.user?.id) {
    throw new AppError("Unauthorized", 401);
  }

  let body: { approved?: unknown };
  try {
    body = await req.json();
  } catch {
    throw new AppError("Invalid JSON body", 400);
  }

  const { id } = await params;
  const rawFinding = await prisma.finding.findFirst({
    where: {
      id,
      scanResult: { pullRequest: { repository: { userId: session.user.id } } },
    },
    include: {
      scanResult: {
        select: {
          pullRequest: {
            select: {
              repository: { select: { id: true, fullName: true } },
            },
          },
        },
      },
    },
  });

  if (!rawFinding) {
    throw new AppError("Finding not found", 404);
  }

  const repo = rawFinding.scanResult.pullRequest.repository;
  const effectiveUser = await resolveUserWithOrgRole(session.user);
  if (!can(effectiveUser, repo.id, "findings:remediate")) {
    throw new AppError("Forbidden: Your role does not allow applying autofix patches", 403);
  }

  const [owner, repoName, ...extra] = repo.fullName.split("/");
  if (!owner || !repoName || extra.length > 0) {
    throw new AppError("Invalid repository fullName", 400);
  }

  const decrypted = decryptFinding(rawFinding) as typeof rawFinding & {
    explanation?: string | null;
  };

  const { appId, privateKey, Octokit: customOctokit } = getGitHubAppCredentials();
  const app = new App({
    appId,
    privateKey,
    ...(customOctokit ? { Octokit: customOctokit } : {}),
  });
  const installation = await app.octokit.rest.apps.getRepoInstallation({ owner, repo: repoName });
  const octokit = await app.getInstallationOctokit(installation.data.id);

  const result = await runDeterministicAutofixPr({
    userId: session.user.id,
    approved: body.approved === true,
    owner,
    repo: repoName,
    finding: {
      id: decrypted.id,
      type: decrypted.type,
      cwe: decrypted.cwe,
      fileLocation: decrypted.fileLocation,
      lineStart: decrypted.lineStart,
      lineEnd: decrypted.lineEnd,
      codeSnippet: decrypted.codeSnippet,
      explanation: decrypted.explanation,
      complianceTags: decrypted.complianceTags,
    },
    octokit: octokit as never,
    prismaClient: prisma,
  });

  if (!result.ok) {
    return NextResponse.json(
      {
        error: result.error,
        branchDeleted: result.branchDeleted,
        codemodId: result.codemodId,
        verification: result.verification,
      },
      { status: result.status },
    );
  }

  return NextResponse.json(result, { status: 201 });
});

export const GET = withRateLimit(getHandler, {
  keyPrefix: "finding-autofix-get",
  limit: 60,
  windowSeconds: 60,
});
export const POST = withRateLimit(postHandler, {
  keyPrefix: "finding-autofix-post",
  limit: 20,
  windowSeconds: 60,
});
