import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { auth } from "@/auth";
import { resolveUserWithOrgRole } from "@/lib/auth/org-role";
import { getUserRole } from "@/lib/auth/permissions";
import { withRateLimit } from "@/lib/middleware/rate-limit";
import { createLogger } from "@/lib/logger";
import {
  exportInstallationArchive,
  InstallationConfirmationError,
  normalizeInstallationTargetId,
} from "@/lib/privacy/installation-erasure";
import { runWithTenantContext } from "@/lib/db/tenant-rls";

export const dynamic = "force-dynamic";

const log = createLogger({ context: { component: "api-admin-installation-export" } });
const NO_STORE = { "Cache-Control": "no-store" } as const;

const exportBodySchema = z
  .object({
    confirmation: z.string().trim().min(1, "Confirmation string is required"),
    repositoryIds: z.array(z.string().trim().min(1)).optional(),
  })
  .strict();

async function postHandler(
  req: NextRequest,
  context: { params: Promise<{ installationId: string }> },
) {
  const session = await auth();
  const effectiveUser = await resolveUserWithOrgRole(session?.user);
  const role = getUserRole(effectiveUser);

  if (!session?.user?.id) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401, headers: NO_STORE });
  }
  if (role !== "OWNER" && role !== "ADMIN") {
    return NextResponse.json(
      { error: "Forbidden: Owner or Admin role required" },
      { status: 403, headers: NO_STORE },
    );
  }

  let installationId: string;
  try {
    const params = await context.params;
    installationId = normalizeInstallationTargetId(decodeURIComponent(params.installationId));
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Invalid installationId" },
      { status: 400, headers: NO_STORE },
    );
  }

  let body: z.infer<typeof exportBodySchema>;
  try {
    const parsed = exportBodySchema.safeParse(await req.json());
    if (!parsed.success) {
      return NextResponse.json(
        {
          error: "Invalid request body",
          issues: parsed.error.issues.map((i) => ({ path: i.path.join("."), message: i.message })),
        },
        { status: 400, headers: NO_STORE },
      );
    }
    body = parsed.data;
  } catch {
    return NextResponse.json(
      { error: "Invalid JSON request body" },
      { status: 400, headers: NO_STORE },
    );
  }

  try {
    const archive = await runWithTenantContext(installationId, () =>
      exportInstallationArchive({
        installationId,
        actorUserId: session.user.id,
        confirmation: body.confirmation,
        repositoryIds: body.repositoryIds,
      }),
    );

    const safeFileId = installationId.replace(/[^A-Za-z0-9._-]/g, "_");
    const stamp = archive.exportedAt.slice(0, 10);
    const filename = `secureflow-installation-${safeFileId}-export-${stamp}.json`;

    return new NextResponse(JSON.stringify(archive, null, 2), {
      status: 200,
      headers: {
        ...NO_STORE,
        "Content-Type": "application/json; charset=utf-8",
        "Content-Disposition": `attachment; filename="${filename}"`,
        "X-Export-Archive-Sha256": archive.manifest.archiveSha256,
      },
    });
  } catch (err) {
    if (err instanceof InstallationConfirmationError) {
      return NextResponse.json({ error: err.message }, { status: 400, headers: NO_STORE });
    }
    log.error("Failed to export installation data archive", { error: err });
    return NextResponse.json(
      { error: "Failed to export installation data archive" },
      { status: 500, headers: NO_STORE },
    );
  }
}

export const POST = withRateLimit(
  postHandler as (req: NextRequest, ...args: unknown[]) => Promise<NextResponse>,
  { limit: 10, windowSeconds: 60, keyPrefix: "admin:installation:export" },
) as (
  req: NextRequest,
  context: { params: Promise<{ installationId: string }> },
) => Promise<NextResponse>;
