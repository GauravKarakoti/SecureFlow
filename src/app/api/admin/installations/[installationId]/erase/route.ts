import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { auth } from "@/auth";
import { resolveUserWithOrgRole } from "@/lib/auth/org-role";
import { getUserRole } from "@/lib/auth/permissions";
import { withRateLimit } from "@/lib/middleware/rate-limit";
import { createLogger } from "@/lib/logger";
import {
  eraseInstallationData,
  InstallationConfigurationError,
  InstallationConfirmationError,
  normalizeInstallationTargetId,
} from "@/lib/privacy/installation-erasure";
import { runWithTenantContext } from "@/lib/db/tenant-rls";

export const dynamic = "force-dynamic";

const log = createLogger({ context: { component: "api-admin-installation-erase" } });
const NO_STORE = { "Cache-Control": "no-store" } as const;

const eraseBodySchema = z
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

  let body: z.infer<typeof eraseBodySchema>;
  try {
    const parsed = eraseBodySchema.safeParse(await req.json());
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
    const receipt = await runWithTenantContext(installationId, () =>
      eraseInstallationData({
        installationId,
        actorUserId: session.user.id,
        confirmation: body.confirmation,
        repositoryIds: body.repositoryIds,
      }),
    );

    return NextResponse.json(
      { erased: true, receipt },
      {
        status: 200,
        headers: {
          ...NO_STORE,
          "X-Erasure-Receipt-Id": receipt.receiptId,
          "X-Erasure-Signature": receipt.signature,
        },
      },
    );
  } catch (err) {
    if (err instanceof InstallationConfirmationError) {
      return NextResponse.json({ error: err.message }, { status: 400, headers: NO_STORE });
    }
    if (err instanceof InstallationConfigurationError) {
      return NextResponse.json({ error: err.message }, { status: 500, headers: NO_STORE });
    }
    log.error("Failed to erase installation data", { error: err });
    return NextResponse.json(
      { error: "Failed to erase installation data" },
      { status: 500, headers: NO_STORE },
    );
  }
}

export const POST = withRateLimit(
  postHandler as (req: NextRequest, ...args: unknown[]) => Promise<NextResponse>,
  { limit: 5, windowSeconds: 60, keyPrefix: "admin:installation:erase" },
) as (
  req: NextRequest,
  context: { params: Promise<{ installationId: string }> },
) => Promise<NextResponse>;
