import { NextRequest, NextResponse } from "next/server";
import { auth } from "@/auth";
import prisma from "@/lib/prisma";
import { withRateLimit, TIERS } from "@/lib/middleware/rate-limit";
import { withErrorHandler, AppError } from "@/lib/middleware/error-handler";
import {
  generateAuditorComplianceDossier,
  generateAuditorPdfHtml,
  type ComplianceExportFilters,
} from "@/lib/compliance/auditor-exporter";
import { buildComplianceSarifDocument } from "@/lib/compliance/sarif-exporter";
import { buildComplianceEvidenceBundle } from "@/lib/compliance/control-mapper";
import { enrichFindingsWithComplianceTags } from "@/lib/policies/compliance-engine";
import { exportResponse } from "@/lib/utils/export-response";
import { validateRequest } from "@/lib/middleware/validate";
import { complianceExportQuerySchema } from "@/lib/validation/schemas";

/**
 * GET /api/compliance/export
 * Generates structured SARIF, PDF/HTML executive summaries, or JSON compliance dossiers.
 */
async function handler(req: NextRequest): Promise<NextResponse> {
  const session = await auth();
  if (!session?.user?.id) {
    throw new AppError("Unauthorized access to compliance export", 401);
  }

  const validation = await validateRequest(req, { query: complianceExportQuerySchema });
  if (!validation.ok) {
    return validation.response;
  }
  const {
    format = "json",
    repositoryId,
    framework,
    from: fromRaw,
    to: toRaw,
    limit = 500,
  } = validation.data.query;
  const from = fromRaw ? new Date(fromRaw) : undefined;
  const to = toRaw ? new Date(toRaw) : undefined;

  const filters: ComplianceExportFilters = {
    repositoryId,
    framework,
    from,
    to,
    limit,
  };

  // ── SARIF 2.1.0 Export ──────────────────────────────────────────────────────
  if (format === "sarif") {
    const fromDate = from || new Date(Date.now() - 90 * 24 * 60 * 60 * 1000);
    const toDate = to || new Date();

    const rawFindings = await prisma.finding.findMany({
      where: {
        createdAt: { gte: fromDate, lte: toDate },
        ...(repositoryId ? { scanResult: { pullRequest: { repositoryId } } } : {}),
      },
      select: {
        id: true,
        type: true,
        severity: true,
        fileLocation: true,
        lineStart: true,
        lineEnd: true,
        explanation: true,
        remediation: true,
        fingerprint: true,
        complianceTags: true,
        cwe: true,
      },
      take: limit,
      orderBy: { createdAt: "desc" },
    });

    const enriched = enrichFindingsWithComplianceTags(rawFindings as any);
    const sarifDoc = buildComplianceSarifDocument(enriched);

    const filename = `secureflow-compliance-${new Date().toISOString().slice(0, 10)}.sarif`;

    return exportResponse(JSON.stringify(sarifDoc, null, 2), {
      contentType: "application/sarif+json; charset=utf-8",
      filename,
      headers: { "X-Compliance-Findings-Count": String(enriched.length) },
    });
  }

  // ── Dossier generation for JSON & PDF/HTML ──────────────────────────────────
  const dossier = await generateAuditorComplianceDossier(filters);

  // ── PDF / HTML Printable Summary ────────────────────────────────────────────
  if (format === "pdf" || format === "html") {
    const html = generateAuditorPdfHtml(dossier);
    const filename = `secureflow-compliance-audit-${dossier.reportId}.html`;

    return exportResponse(html, {
      contentType: "text/html; charset=utf-8",
      filename,
      headers: { "X-Compliance-Report-Id": dossier.reportId },
    });
  }

  // ── JSON Compliance Dossier (Default) ───────────────────────────────────────
  const dossierFindings = Array.isArray((dossier as { findings?: unknown[] }).findings)
    ? (
        dossier as {
          findings: Array<{
            id?: string;
            cwe?: string | null;
            severity?: string;
            status?: string;
            fingerprint?: string | null;
          }>;
        }
      ).findings
    : [];
  const controlBundle = buildComplianceEvidenceBundle(
    dossierFindings.map((f, idx) => ({
      id: f.id ?? `finding-${idx}`,
      cwe: f.cwe ?? null,
      severity: f.severity ?? "MEDIUM",
      status: f.status,
      fingerprint: f.fingerprint ?? null,
    })),
  );

  return NextResponse.json(
    {
      ...dossier,
      controlBundle,
    },
    {
      status: 200,
      headers: {
        "Cache-Control": "no-store",
        "X-Compliance-Report-Id": dossier.reportId,
      },
    },
  );
}

export const GET = withRateLimit(
  withErrorHandler(handler) as (req: NextRequest) => Promise<NextResponse>,
  { ...TIERS.STANDARD, keyPrefix: "compliance:export:get" },
);
