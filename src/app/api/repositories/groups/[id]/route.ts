import { NextRequest, NextResponse } from "next/server";
import { auth } from "@/auth";
import { resolveUserWithOrgRole } from "@/lib/auth/org-role";
import { can, PermissionDeniedError } from "@/lib/auth/permissions";
import { deleteRepositoryGroup, updateRepositoryGroup } from "@/lib/repositories/groups";

export const dynamic = "force-dynamic";

export async function PATCH(
  req: NextRequest,
  context: { params: Promise<{ id: string }> },
) {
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

  const { id } = await context.params;
  const groupId = decodeURIComponent(id || "").trim();
  if (!groupId) {
    return NextResponse.json({ error: "Group ID is required." }, { status: 400 });
  }

  try {
    const body = (await req.json()) as {
      name?: string;
      description?: string | null;
      color?: string | null;
      repositoryIds?: string[];
      addRepositoryIds?: string[];
      removeRepositoryIds?: string[];
    };

    const group = await updateRepositoryGroup(
      session.user.id,
      groupId,
      {
        ...(body?.name !== undefined ? { name: body.name } : {}),
        ...(body?.description !== undefined ? { description: body.description } : {}),
        ...(body?.color !== undefined ? { color: body.color } : {}),
        ...(Array.isArray(body?.repositoryIds) ? { repositoryIds: body.repositoryIds } : {}),
        ...(Array.isArray(body?.addRepositoryIds)
          ? { addRepositoryIds: body.addRepositoryIds }
          : {}),
        ...(Array.isArray(body?.removeRepositoryIds)
          ? { removeRepositoryIds: body.removeRepositoryIds }
          : {}),
      },
      session.user.id,
    );
    return NextResponse.json({ ok: true, group });
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : "Failed to update repository group.";
    const status = message === "Repository group not found." ? 404 : 400;
    return NextResponse.json({ error: message }, { status });
  }
}

export async function DELETE(
  _req: NextRequest,
  context: { params: Promise<{ id: string }> },
) {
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

  const { id } = await context.params;
  const groupId = decodeURIComponent(id || "").trim();
  if (!groupId) {
    return NextResponse.json({ error: "Group ID is required." }, { status: 400 });
  }

  try {
    const deleted = await deleteRepositoryGroup(session.user.id, groupId, session.user.id);
    return NextResponse.json({ ok: true, deleted });
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : "Failed to delete repository group.";
    const status = message === "Repository group not found." ? 404 : 400;
    return NextResponse.json({ error: message }, { status });
  }
}

