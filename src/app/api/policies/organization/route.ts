import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { auth } from "@/auth";
import { resolveUserWithOrgRole } from "@/lib/auth/org-role";
import { can, PermissionDeniedError } from "@/lib/auth/permissions";
import { getOrganizationPolicySet, upsertOrganizationPolicySet } from "@/lib/actions/org-policy";

export const dynamic = "force-dynamic";

const orgRuleSchema = z.object({
  policyTemplateId: z.string().trim().min(1),
  isActive: z.boolean(),
  severityOverride: z.enum(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]).nullable().optional(),
  enforcementMode: z.enum(["ENFORCE", "SHADOW"]).nullable().optional(),
  isLocked: z.boolean().optional(),
});

const updateOrgPolicySetSchema = z
  .object({
    organizationSlug: z.string().trim().min(1).max(120).optional(),
    name: z.string().trim().min(1).max(120).optional(),
    gateBlockOn: z.string().trim().nullable().optional(),
    gateReviewOn: z.string().trim().nullable().optional(),
    minCommentConfidence: z.string().trim().nullable().optional(),
    minBlockingConfidence: z.string().trim().nullable().optional(),
    filterBlocking: z.boolean().nullable().optional(),
    includeDefaults: z.boolean().nullable().optional(),
    skipDrafts: z.boolean().nullable().optional(),
    requestChangesOnCritical: z.boolean().nullable().optional(),
    commitEmailCheckEnabled: z.boolean().nullable().optional(),
    enabledPresets: z.array(z.string().trim()).nullable().optional(),
    lockedSettings: z.array(z.string().trim()).nullable().optional(),
    lockedPolicyIds: z.array(z.string().trim()).nullable().optional(),
    ruleDefaults: z.array(orgRuleSchema).optional(),
  })
  .strict();

export async function GET(req: NextRequest) {
  const session = await auth();
  if (!session?.user?.id) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const effectiveUser = await resolveUserWithOrgRole(session.user);
  if (!can(effectiveUser, null, "policies:read")) {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  }

  const slug = req.nextUrl.searchParams.get("organizationSlug") || "default";
  const policySet = await getOrganizationPolicySet(slug);
  if (!policySet) {
    return NextResponse.json({ error: "Unable to load organization policy set" }, { status: 404 });
  }

  return NextResponse.json(policySet, {
    headers: { "Cache-Control": "private, no-store" },
  });
}

export async function PUT(req: NextRequest) {
  const session = await auth();
  if (!session?.user?.id) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const effectiveUser = await resolveUserWithOrgRole(session.user);
  if (!can(effectiveUser, null, "policies:edit") || !can(effectiveUser, null, "settings:edit")) {
    return NextResponse.json(
      { error: new PermissionDeniedError("policies:edit").message },
      { status: 403 },
    );
  }

  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: "Invalid JSON request body" }, { status: 400 });
  }

  const parsed = updateOrgPolicySetSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      {
        error: "Invalid organization policy set payload",
        issues: parsed.error.issues.map((i) => ({ path: i.path.join("."), message: i.message })),
      },
      { status: 400 },
    );
  }

  const result = await upsertOrganizationPolicySet(parsed.data);
  if (!result.ok) {
    const status = result.error?.toLowerCase().includes("forbidden") ? 403 : 400;
    return NextResponse.json({ error: result.error }, { status });
  }

  return NextResponse.json(
    { ok: true, policySet: result.policySet },
    { status: 200, headers: { "Cache-Control": "private, no-store" } },
  );
}
