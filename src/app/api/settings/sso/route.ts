import { NextRequest, NextResponse } from "next/server";
import { auth } from "@/auth";
import { resolveUserWithOrgRole } from "@/lib/auth/org-role";
import { can, PermissionDeniedError } from "@/lib/auth/permissions";
import {
  getOrganizationSsoConfig,
  testSavedSsoConnection,
  upsertOrganizationSsoConfig,
  type OrganizationSsoConfigInput,
} from "@/lib/auth/sso";

export const dynamic = "force-dynamic";

export async function GET(req: NextRequest) {
  const session = await auth();
  if (!session?.user?.id) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const effectiveUser = await resolveUserWithOrgRole(session.user);
  if (!can(effectiveUser, null, "settings:read")) {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  }

  const org = (req.nextUrl.searchParams.get("org") || "default").trim() || "default";
  const config = await getOrganizationSsoConfig(org);
  return NextResponse.json({ config });
}

export async function PUT(req: NextRequest) {
  const session = await auth();
  if (!session?.user?.id) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const effectiveUser = await resolveUserWithOrgRole(session.user);
  if (!can(effectiveUser, null, "settings:edit")) {
    return NextResponse.json(
      { error: new PermissionDeniedError("settings:edit").message },
      { status: 403 },
    );
  }

  try {
    const body = (await req.json()) as OrganizationSsoConfigInput;
    const saved = await upsertOrganizationSsoConfig(body, session.user.id);
    return NextResponse.json({ ok: true, config: saved });
  } catch (err: unknown) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Failed to save SSO configuration." },
      { status: 400 },
    );
  }
}

export async function POST(req: NextRequest) {
  const session = await auth();
  if (!session?.user?.id) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const effectiveUser = await resolveUserWithOrgRole(session.user);
  if (!can(effectiveUser, null, "settings:edit")) {
    return NextResponse.json(
      { error: new PermissionDeniedError("settings:edit").message },
      { status: 403 },
    );
  }

  try {
    const body = (await req.json().catch(() => ({}))) as { organizationSlug?: string };
    const orgSlug =
      typeof body?.organizationSlug === "string" && body.organizationSlug.trim()
        ? body.organizationSlug.trim()
        : "default";
    const result = await testSavedSsoConnection(orgSlug, session.user.id);
    return NextResponse.json(result, { status: result.ok ? 200 : 400 });
  } catch (err: unknown) {
    return NextResponse.json(
      { ok: false, message: err instanceof Error ? err.message : "Failed to test SSO connection." },
      { status: 400 },
    );
  }
}
