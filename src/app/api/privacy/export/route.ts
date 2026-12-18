import { NextRequest, NextResponse } from "next/server";
import { auth } from "@/auth";
import prisma from "@/lib/prisma";
import { exportUserPrivacyArchive } from "@/lib/privacy/account-privacy";
import {
  buildPrivacyExportManifest,
  stripSensitiveExportFields,
} from "@/lib/privacy/export-manifest";
import { sanitizeAuditLogInput } from "@/lib/audit/minimization";
import { withRateLimit } from "@/lib/middleware/rate-limit";
import { createLogger } from "@/lib/logger";

export const dynamic = "force-dynamic";

const log = createLogger({ context: { component: "api-privacy-export" } });
const NO_STORE = { "Cache-Control": "no-store" } as const;

async function handler(_req: NextRequest) {
  const session = await auth();
  const userId = session?.user?.id;

  if (!userId) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401, headers: NO_STORE });
  }

  try {
    const archive = await exportUserPrivacyArchive(userId);
    if (!archive) {
      return NextResponse.json({ error: "Account not found" }, { status: 404, headers: NO_STORE });
    }

    try {
      if (prisma.auditLog?.create) {
        await prisma.auditLog.create({
          data: sanitizeAuditLogInput({
            userId,
            action: "PRIVACY_DATA_EXPORT",
            resource: `user:${userId}`,
            decision: "EXPORTED",
            metadata: {
              repositoriesCount: archive.repositories.length,
              findingsCount: archive.findings.length,
              auditEntriesCount: archive.auditEntries.length,
            },
          }),
        });
      }
    } catch {
      // Non-fatal: archive export should still download
    }

    const dateStamp = new Date().toISOString().slice(0, 10);
    const filename = `secureflow-privacy-export-${dateStamp}.json`;
    const sanitizedArchive = stripSensitiveExportFields(
      archive as unknown as Record<string, unknown>,
    );
    const manifest = buildPrivacyExportManifest(sanitizedArchive);

    return new NextResponse(JSON.stringify(sanitizedArchive, null, 2), {
      status: 200,
      headers: {
        ...NO_STORE,
        "Content-Type": "application/json; charset=utf-8",
        "Content-Disposition": `attachment; filename="${filename}"`,
        "X-Privacy-Manifest-Sha256": manifest.archiveSha256,
      },
    });
  } catch (error) {
    log.error("Failed to generate privacy export archive", { error });
    return NextResponse.json(
      { error: "Failed to export account data" },
      { status: 500, headers: NO_STORE },
    );
  }
}

export const GET = withRateLimit(
  handler as (req: NextRequest, ...args: unknown[]) => Promise<NextResponse>,
  { limit: 10, windowSeconds: 60, keyPrefix: "privacy:export:ip" },
) as (req: NextRequest) => Promise<NextResponse>;
