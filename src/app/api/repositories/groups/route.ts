import { NextRequest, NextResponse } from "next/server";
import { auth } from "@/auth";
import { resolveUserWithOrgRole } from "@/lib/auth/org-role";
import { can, PermissionDeniedError } from "@/lib/auth/permissions";
import { createRepositoryGroup, listRepositoryGroupsWithStats } from "@/lib/repositories/groups";

export const dynamic = "force-dynamic";

export async function GET() {
  const session = await auth();
  if (!session?.user?.id) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const effectiveUser = await resolveUserWithOrgRole(session.user);
  if (!can(effectiveUser, null, "findings:read")) {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  }

  const payload = await listRepositoryGroupsWithStats(session.user.id);
  return NextResponse.json(payload, {
    headers: { "Cache-Control": "private, no-store" },
  });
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
    const body = (await req.json()) as {
      name?: string;
      description?: string | null;
      color?: string | null;
      repositoryIds?: string[];
    };
    const group = await createRepositoryGroup(
      session.user.id,
      {
        name: String(body?.name ?? ""),
        description: body?.description ?? null,
        color: body?.color ?? null,
        repositoryIds: Array.isArray(body?.repositoryIds) ? body.repositoryIds : [],
      },
      session.user.id,
    );
    return NextResponse.json({ ok: true, group }, { status: 201 });
  } catch (err: unknown) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Failed to create repository group." },
      { status: 400 },
    );
  }
}
