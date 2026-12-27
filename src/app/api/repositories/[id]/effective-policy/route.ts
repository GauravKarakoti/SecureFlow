import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { auth } from "@/auth";
import { resolveUserWithOrgRole } from "@/lib/auth/org-role";
import { can, PermissionDeniedError } from "@/lib/auth/permissions";
import {
  getRepositoryEffectivePolicyForUser,
  resetRepositoryPolicyOverrides,
  updateRepositoryEffectivePolicyOverrides,
} from "@/lib/actions/org-policy";

export const dynamic = "force-dynamic";

const ruleOverridePatchSchema = z.object({
  policyTemplateId: z.string().trim().min(1),
  isActive: z.boolean().nullable().optional(),
  severityOverride: z.enum(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]).nullable().optional(),
  enforcementMode: z.enum(["ENFORCE", "SHADOW"]).nullable().optional(),
  reset: z.boolean().optional(),
});

const repoOverridePatchSchema = z
  .object({
    settings: z
      .object({
        gateBlockOn: z.enum(["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"]).nullable().optional(),
        gateReviewOn: z.enum(["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"]).nullable().optional(),
        minCommentConfidence: z.enum(["HIGH", "MEDIUM", "LOW"]).nullable().optional(),
        minBlockingConfidence: z.enum(["HIGH", "MEDIUM", "LOW"]).nullable().optional(),
        filterBlocking: z.boolean().nullable().optional(),
        includeDefaults: z.boolean().nullable().optional(),
        skipDrafts: z.boolean().nullable().optional(),
        requestChangesOnCritical: z.boolean().nullable().optional(),
        commitEmailCheckEnabled: z.boolean().nullable().optional(),
        enabledPresets: z.array(z.string().trim()).nullable().optional(),
      })
      .strict()
      .optional(),
    rules: z.array(ruleOverridePatchSchema).optional(),
  })
  .strict();

export async function GET(_req: NextRequest, context: { params: Promise<{ id: string }> }) {
  const session = await auth();
  if (!session?.user?.id) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const effectiveUser = await resolveUserWithOrgRole(session.user);
  if (!can(effectiveUser, null, "policies:read")) {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  }

  const { id } = await context.params;
  const payload = await getRepositoryEffectivePolicyForUser(session.user.id, id);
  if (!payload) {
    return NextResponse.json({ error: "Repository not found" }, { status: 404 });
  }

  return NextResponse.json(payload, {
    headers: { "Cache-Control": "private, no-store" },
  });
}

export async function PUT(req: NextRequest, context: { params: Promise<{ id: string }> }) {
  const session = await auth();
  if (!session?.user?.id) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const effectiveUser = await resolveUserWithOrgRole(session.user);
  if (!can(effectiveUser, null, "settings:edit") && !can(effectiveUser, null, "policies:edit")) {
    return NextResponse.json(
      { error: new PermissionDeniedError("settings:edit").message },
      { status: 403 },
    );
  }

  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: "Invalid JSON request body" }, { status: 400 });
  }

  const parsed = repoOverridePatchSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      {
        error: "Invalid repository policy override payload",
        issues: parsed.error.issues.map((i) => ({ path: i.path.join("."), message: i.message })),
      },
      { status: 400 },
    );
  }

  const { id } = await context.params;
  const result = await updateRepositoryEffectivePolicyOverrides(id, parsed.data, {
    userId: session.user.id,
  });

  if (!result.ok) {
    return NextResponse.json(
      {
        ok: false,
        error: result.error,
        blockedAttempts: result.blockedAttempts ?? [],
      },
      { status: result.status },
    );
  }

  return NextResponse.json(
    {
      ok: true,
      effectivePolicy: result.effectivePolicy,
    },
    { status: 200, headers: { "Cache-Control": "private, no-store" } },
  );
}

export async function DELETE(_req: NextRequest, context: { params: Promise<{ id: string }> }) {
  const session = await auth();
  if (!session?.user?.id) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const effectiveUser = await resolveUserWithOrgRole(session.user);
  if (!can(effectiveUser, null, "settings:edit") && !can(effectiveUser, null, "policies:edit")) {
    return NextResponse.json(
      { error: new PermissionDeniedError("settings:edit").message },
      { status: 403 },
    );
  }

  const { id } = await context.params;
  const result = await resetRepositoryPolicyOverrides(id, { userId: session.user.id });

  if (!result.ok) {
    return NextResponse.json({ ok: false, error: result.error }, { status: result.status });
  }

  return NextResponse.json(
    { ok: true, effectivePolicy: result.effectivePolicy },
    { status: 200, headers: { "Cache-Control": "private, no-store" } },
  );
}
