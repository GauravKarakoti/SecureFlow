import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { auth } from "@/auth";
import { withErrorHandler, AppError } from "@/lib/middleware/error-handler";
import { withRateLimit } from "@/lib/middleware/rate-limit";
import { can } from "@/lib/auth/permissions";
import { resolveUserWithOrgRole } from "@/lib/auth/org-role";
import {
  confirmDismissalPatternSuggestion,
  listDismissalPatternSuggestions,
  rejectDismissalPatternSuggestion,
} from "@/lib/triage/pattern-suggestion-service";

const confirmSchema = z.object({
  action: z.literal("confirm"),
  signature: z.string().regex(/^dpsig_[a-f0-9]+$/i, "Invalid similarity signature"),
  ruleKey: z.string().trim().min(1).max(120),
  matchCategory: z.string().trim().min(1).max(60),
  matchPolicy: z.string().trim().max(120).optional().nullable(),
  pathGlob: z.string().trim().min(1).max(240),
  mode: z.enum(["SUPPRESS", "DOWNGRADE"]),
  targetSeverity: z.enum(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]).optional().nullable(),
  scope: z.enum(["SELECTED", "ALL"]),
  repositoryIds: z.array(z.string().trim().min(1)).default([]),
  highestSeverity: z.string().trim().optional().nullable(),
  reason: z
    .string()
    .trim()
    .min(8, "Audit justification reason must be at least 8 characters")
    .max(500),
  expiresAt: z.string().trim().optional().nullable(),
  ttlDays: z.number().int().min(1).max(365).optional(),
});

const rejectSchema = z.object({
  action: z.literal("reject"),
  signature: z.string().regex(/^dpsig_[a-f0-9]+$/i, "Invalid similarity signature"),
  reason: z.string().trim().max(300).optional().nullable(),
  ruleKey: z.string().trim().max(120).optional().nullable(),
  pathPattern: z.string().trim().max(240).optional().nullable(),
  repositoryIds: z.array(z.string().trim().min(1)).optional(),
});

const actionSchema = z.discriminatedUnion("action", [confirmSchema, rejectSchema]);

const getHandler = withErrorHandler(async function GET(req: NextRequest) {
  const session = await auth();
  if (!session?.user?.id) {
    throw new AppError("Unauthorized", 401);
  }

  const effectiveUser = await resolveUserWithOrgRole(session.user);
  const repoId = req.nextUrl.searchParams.get("repositoryId")?.trim() || undefined;
  const thresholdRaw = req.nextUrl.searchParams.get("threshold");
  const threshold = thresholdRaw ? Number(thresholdRaw) : undefined;

  if (!can(effectiveUser, repoId ?? null, "suppression_rules:manage")) {
    throw new AppError("Forbidden: Maintainer role required", 403);
  }

  const suggestions = await listDismissalPatternSuggestions({
    userId: session.user.id,
    repositoryId: repoId,
    threshold: Number.isFinite(threshold) ? threshold : undefined,
  });

  return NextResponse.json(
    { suggestions, count: suggestions.length },
    { status: 200, headers: { "Cache-Control": "private, no-store" } },
  );
});

const postHandler = withErrorHandler(async function POST(req: NextRequest) {
  const session = await auth();
  if (!session?.user?.id) {
    throw new AppError("Unauthorized", 401);
  }

  let body: unknown;
  try {
    body = await req.json();
  } catch {
    throw new AppError("Invalid JSON body", 400);
  }

  const parsed = actionSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { error: "Validation failed", details: parsed.error.flatten() },
      { status: 400 },
    );
  }

  const effectiveUser = await resolveUserWithOrgRole(session.user);
  const data = parsed.data;
  const scopeRepo =
    data.action === "confirm" && data.scope === "SELECTED" && data.repositoryIds.length === 1
      ? data.repositoryIds[0]!
      : null;

  if (!can(effectiveUser, scopeRepo, "suppression_rules:manage")) {
    throw new AppError("Forbidden: Maintainer confirmation required", 403);
  }

  if (data.action === "reject") {
    const res = await rejectDismissalPatternSuggestion({
      signature: data.signature,
      maintainerId: session.user.id,
      reason: data.reason,
      ruleKey: data.ruleKey,
      pathPattern: data.pathPattern,
      repositoryIds: data.repositoryIds,
    });
    if (!res.ok) {
      throw new AppError(res.error, 400);
    }
    return NextResponse.json({ ok: true, rejected: res.signature }, { status: 200 });
  }

  const confirmRes = await confirmDismissalPatternSuggestion({
    signature: data.signature,
    ruleKey: data.ruleKey,
    matchCategory: data.matchCategory,
    matchPolicy: data.matchPolicy,
    pathGlob: data.pathGlob,
    mode: data.mode,
    targetSeverity: data.targetSeverity,
    scope: data.scope,
    repositoryIds: data.repositoryIds,
    highestSeverity: data.highestSeverity,
    reason: data.reason,
    expiresAt: data.expiresAt,
    ttlDays: data.ttlDays,
    maintainerId: session.user.id,
  });

  if (!confirmRes.ok) {
    throw new AppError(confirmRes.error, confirmRes.status);
  }

  return NextResponse.json(
    { ok: true, mode: confirmRes.mode, rule: confirmRes.rule },
    { status: 201 },
  );
});

export const GET = withRateLimit(getHandler, {
  keyPrefix: "triage-pattern-suggestions-get",
  limit: 60,
  windowSeconds: 60,
});
export const POST = withRateLimit(postHandler, {
  keyPrefix: "triage-pattern-suggestions-post",
  limit: 30,
  windowSeconds: 60,
});
