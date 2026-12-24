import { NextRequest, NextResponse } from "next/server";
import { auth } from "@/auth";
import prisma from "@/lib/prisma";
import { withErrorHandler } from "@/lib/middleware/error-handler";
import { decryptFinding } from "@/lib/security/finding-encryption";
import {
  buildFindingsWhere,
  buildFindingsWhereContext,
  fromSearchParams,
} from "@/lib/findings/query";
import { getUserTriage, triageKey } from "@/lib/triage/queries";
import { authenticateCalendarFeedToken } from "@/lib/findings/calendar-feed-token";
import {
  buildRemediationCalendarIcs,
  type CalendarFindingInput,
} from "@/lib/findings/calendar-ics";

export const dynamic = "force-dynamic";

const MAX_CALENDAR_FINDINGS = 2000;

function resolvePublicBaseUrl(req: NextRequest): string {
  const configured =
    process.env.NEXT_PUBLIC_APP_URL || process.env.NEXTAUTH_URL || process.env.AUTH_URL;
  if (configured) {
    try {
      return new URL(configured).origin;
    } catch {
      // Fallback to request origin
    }
  }
  return req.nextUrl.origin || "https://app.secureflow.local";
}

/**
 * GET /api/findings/calendar
 *
 * Returns an RFC 5545 `.ics` calendar of active findings with remediation due dates.
 * Supports authenticated dashboard downloads as well as private subscribable feeds
 * authenticated with a revocable `?token=...` query parameter (#3077).
 */
export const GET = withErrorHandler(async (req: NextRequest) => {
  const searchParams = req.nextUrl.searchParams;
  const rawToken = searchParams.get("token");

  let userId: string | null = null;
  if (rawToken !== null) {
    const tokenAuth = await authenticateCalendarFeedToken(rawToken);
    if (!tokenAuth) {
      return NextResponse.json(
        { error: "Unauthorized", message: "Invalid or revoked calendar feed token" },
        { status: 401 },
      );
    }
    userId = tokenAuth.userId;
  } else {
    const session = await auth();
    userId = session?.user?.id ?? null;
  }

  if (!userId) {
    return NextResponse.json(
      { error: "Unauthorized", message: "Authentication or valid feed token required" },
      { status: 401 },
    );
  }

  const repositoryId =
    searchParams.get("repositoryId")?.trim() || searchParams.get("repo")?.trim() || null;
  const rawOwner =
    searchParams.get("ownerId")?.trim() ||
    searchParams.get("owner")?.trim() ||
    searchParams.get("assignee")?.trim() ||
    null;

  const ownerId =
    rawOwner === "assigned_to_me" ? userId : rawOwner && rawOwner.length > 0 ? rawOwner : null;

  const rawParams: Record<string, string | string[]> = {};
  for (const key of new Set(searchParams.keys())) {
    if (key === "token" || key === "download") continue;
    const vals = searchParams.getAll(key);
    rawParams[key] = vals.length > 1 ? vals : vals[0]!;
  }
  if (repositoryId && !rawParams.repositoryId) {
    rawParams.repositoryId = repositoryId;
  }

  const query = fromSearchParams(rawParams);
  const triage = await getUserTriage(userId);
  const context = buildFindingsWhereContext(userId, triage);
  const where = buildFindingsWhere(context, query, { includeDismissed: false });

  const rows = await prisma.finding.findMany({
    where,
    orderBy: [{ createdAt: "asc" }, { id: "asc" }],
    take: MAX_CALENDAR_FINDINGS,
    include: {
      scanResult: {
        include: {
          pullRequest: {
            include: {
              repository: { select: { id: true, fullName: true } },
            },
          },
        },
      },
    },
  });

  const assigneeIds = new Set<string>();
  for (const entry of triage.byKey.values()) {
    if (entry.assigneeId) assigneeIds.add(entry.assigneeId);
  }
  const assigneeMap = new Map<string, string>();
  if (assigneeIds.size > 0 && typeof prisma.user?.findMany === "function") {
    const users = await prisma.user.findMany({
      where: { id: { in: Array.from(assigneeIds) } },
      select: { id: true, name: true, codename: true, githubLogin: true },
    });
    for (const u of users) {
      const label = u.codename || u.githubLogin || u.name || u.id;
      assigneeMap.set(u.id, label);
    }
  }

  const calendarFindings: CalendarFindingInput[] = rows.map((raw: any) => {
    const finding = decryptFinding(raw);
    const pullRequest = finding.scanResult.pullRequest;
    const repoId = pullRequest.repository?.id ?? pullRequest.repositoryId ?? "";
    const repoFullName = pullRequest.repository?.fullName ?? "repository";
    const triageEntry = triage.byKey.get(triageKey(repoId, finding.fingerprint));
    const assigneeId = triageEntry?.assigneeId ?? null;

    return {
      id: finding.id,
      type: finding.type,
      severity: finding.severity,
      cwe: finding.cwe ?? null,
      fileLocation: finding.fileLocation,
      lineStart: finding.lineStart ?? null,
      createdAt: finding.createdAt,
      triageStatus: triageEntry?.status ?? "OPEN",
      suppressionStatus: finding.suppressionStatus ?? null,
      repositoryId: repoId,
      repositoryFullName: repoFullName,
      assigneeId,
      assigneeName: assigneeId ? (assigneeMap.get(assigneeId) ?? null) : null,
      pullRequestNumber: pullRequest.prNumber ?? null,
    };
  });

  const icsBody = buildRemediationCalendarIcs(calendarFindings, {
    baseUrl: resolvePublicBaseUrl(req),
    repositoryId,
    ownerId,
  });

  const isAttachment = searchParams.get("download") === "1";
  const disposition = isAttachment
    ? 'attachment; filename="secureflow-remediation-due-dates.ics"'
    : 'inline; filename="secureflow-remediation-due-dates.ics"';

  return new NextResponse(icsBody, {
    status: 200,
    headers: {
      "Content-Type": "text/calendar; charset=utf-8",
      "Content-Disposition": disposition,
      "Cache-Control": "private, no-store",
      "X-Content-Type-Options": "nosniff",
    },
  });
});
