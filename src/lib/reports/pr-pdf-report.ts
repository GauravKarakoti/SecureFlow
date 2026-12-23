/**
 * Server-side Pull Request Security & Audit PDF Report Builder (#2654).
 *
 * Produces a portable audit PDF containing:
 *  - Summary (PR metadata, latest scan decision, risk score, severity counts)
 *  - Findings grouped by severity (with remediation, CWE, triage status, and masked snippets)
 *  - Policy & Triage Decisions (scan verdict history + reviewer triage decisions)
 *
 * All untrusted text (code snippets, explanations, remediation, reviewer notes) is
 * masked identically to the dashboard via `maskFindingText`.
 */

import { maskFindingText } from "@/lib/armor/secret-masking";
import { parseStoredSeverity, storedSeverityRank, type StoredSeverity } from "@/lib/severity";
import { PdfDocumentBuilder } from "./pdf-document";
import {
  boundExportFindings,
  escapeReportHtml,
  guardReportHtmlSize,
  type GuardedHtmlResult,
} from "./token-scope-size-guard";

export interface PrReportFindingInput {
  id: string;
  type: string;
  severity: string;
  fileLocation: string;
  lineStart?: number | null;
  lineEnd?: number | null;
  codeSnippet?: string | null;
  explanation?: string | null;
  remediation?: string | null;
  cwe?: string | null;
  fingerprint: string;
  triageStatus?: string | null;
  triageReason?: string | null;
  triageNote?: string | null;
  triageExpiresAt?: Date | string | null;
  suppressionStatus?: string | null;
}

export interface PrReportScanInput {
  id: string;
  headSha?: string | null;
  riskScore: number;
  policyDecision: string;
  createdAt: Date | string;
  isPartial?: boolean;
  findingsCount: number;
}

export interface PrPdfReportInput {
  pullRequest: {
    id: string;
    prNumber: number;
    title: string;
    state?: string | null;
    status: string;
    authorLogin?: string | null;
    repositoryFullName: string;
    createdAt: Date | string;
  };
  scans: PrReportScanInput[];
  findings: PrReportFindingInput[];
  generatedAt?: Date;
  generatedBy?: string | null;
}

export interface PrPdfReportResult {
  pdf: Buffer;
  pageCount: number;
  plainText: string;
  severityCounts: Record<StoredSeverity, number>;
}

const SEVERITY_BUCKETS: readonly StoredSeverity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];

function formatDateUtc(value: Date | string | null | undefined): string {
  if (!value) return "N/A";
  const d = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(d.getTime())) return "N/A";
  return d.toISOString().replace("T", " ").slice(0, 19) + " UTC";
}

function formatLocation(
  fileLocation: string,
  lineStart?: number | null,
  lineEnd?: number | null,
): string {
  const file = fileLocation?.trim() || "Unknown file";
  if (typeof lineStart !== "number" || !Number.isFinite(lineStart)) return file;
  if (typeof lineEnd === "number" && Number.isFinite(lineEnd) && lineEnd !== lineStart) {
    return `${file}:${lineStart}-${lineEnd}`;
  }
  return `${file}:${lineStart}`;
}

function maskOptionalText(value: string | null | undefined): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  if (!trimmed) return null;
  return maskFindingText(trimmed);
}

/**
 * Generates a safe attachment filename for a PR audit PDF report.
 */
export function sanitizePrReportFilename(
  repositoryFullName: string,
  prNumber: number,
  now: Date = new Date(),
): string {
  const slug = (repositoryFullName || "repository")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 48);
  const datePart = now.toISOString().slice(0, 10);
  const safePr = Number.isFinite(prNumber) ? Math.max(0, Math.floor(prNumber)) : 0;
  return `secureflow-${slug || "repo"}-pr-${safePr}-report-${datePart}.pdf`;
}

/**
 * Builds the Pull Request PDF report buffer and metadata completely server-side.
 */
export function buildPrPdfReport(input: PrPdfReportInput): PrPdfReportResult {
  const generatedAt = input.generatedAt ?? new Date();
  const { pullRequest, scans, findings } = input;
  const latestScan = scans[0] ?? null;

  const severityCounts: Record<StoredSeverity, number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
    INFO: 0,
  };

  const sortedFindings = [...findings].sort((a, b) => {
    const rankDiff = storedSeverityRank(a.severity) - storedSeverityRank(b.severity);
    if (rankDiff !== 0) return rankDiff;
    return (a.fileLocation || "").localeCompare(b.fileLocation || "");
  });

  for (const f of sortedFindings) {
    const bucket = parseStoredSeverity(f.severity) ?? "INFO";
    severityCounts[bucket] += 1;
  }

  const doc = new PdfDocumentBuilder({
    footerLabel: `SecureFlow Audit Report - ${pullRequest.repositoryFullName} PR #${pullRequest.prNumber}`,
  });

  // ── Title Banner ────────────────────────────────────────────────────────────
  doc.addParagraph("SecureFlow Pull Request Security Report", {
    font: "F2",
    fontSize: 17,
    lineHeight: 22,
    color: { r: 0.08, g: 0.11, b: 0.18 },
    spaceAfter: 2,
  });
  doc.addParagraph(
    `${pullRequest.repositoryFullName} - PR #${pullRequest.prNumber}: ${pullRequest.title}`,
    {
      font: "F2",
      fontSize: 11.5,
      lineHeight: 16,
      color: { r: 0.25, g: 0.29, b: 0.36 },
      spaceAfter: 6,
    },
  );
  doc.drawRule({ r: 0.35, g: 0.16, b: 0.89 }, 1.25);

  // ── 1. Summary ──────────────────────────────────────────────────────────────
  doc.addSectionHeading("Summary");
  doc.addKeyValue("Repository", pullRequest.repositoryFullName);
  doc.addKeyValue("Pull Request", `#${pullRequest.prNumber} (${pullRequest.state || "OPEN"})`);
  doc.addKeyValue("Author", pullRequest.authorLogin || "Unknown");
  doc.addKeyValue("PR Policy Status", pullRequest.status);
  doc.addKeyValue("Generated At", formatDateUtc(generatedAt));
  if (input.generatedBy) {
    doc.addKeyValue("Generated By", input.generatedBy);
  }
  doc.addKeyValue("PR Created", formatDateUtc(pullRequest.createdAt));

  if (latestScan) {
    doc.addKeyValue("Latest Scan ID", latestScan.id);
    doc.addKeyValue("Latest Commit SHA", latestScan.headSha || "Unknown");
    doc.addKeyValue("Latest Gate Decision", latestScan.policyDecision);
    doc.addKeyValue("Latest Risk Score", String(latestScan.riskScore));
    if (latestScan.isPartial) {
      doc.addKeyValue(
        "Scan Coverage",
        "Partial scan (some files exceeded limits or pagination cap)",
      );
    }
  } else {
    doc.addKeyValue("Latest Scan", "No scan results recorded");
  }

  doc.addSpacer(4);
  doc.addParagraph(
    `Total Active Findings (${sortedFindings.length}): CRITICAL=${severityCounts.CRITICAL}, HIGH=${severityCounts.HIGH}, MEDIUM=${severityCounts.MEDIUM}, LOW=${severityCounts.LOW}, INFO=${severityCounts.INFO}`,
    {
      font: "F2",
      fontSize: 9.5,
      lineHeight: 14,
      spaceAfter: 6,
    },
  );

  // ── 2. Policy & Triage Decisions ────────────────────────────────────────────
  doc.addSectionHeading("Decisions (Policy Gates & Triage)");

  if (scans.length === 0) {
    doc.addParagraph("No automated policy gate decisions recorded for this pull request.", {
      indent: 8,
    });
  } else {
    doc.addParagraph("Automated Scan Gate Verdicts:", {
      font: "F2",
      fontSize: 10,
      spaceAfter: 3,
    });
    for (let i = 0; i < scans.length; i++) {
      const s = scans[i]!;
      const sha = s.headSha ? s.headSha.slice(0, 7) : "unknown";
      const label = i === 0 ? "Latest" : `Scan #${scans.length - i}`;
      const partialNote = s.isPartial ? " [PARTIAL]" : "";
      doc.addParagraph(
        `- ${label} (${sha}) at ${formatDateUtc(s.createdAt)}: Decision=${s.policyDecision}, Risk=${s.riskScore}, Findings=${s.findingsCount}${partialNote}`,
        { fontSize: 9, lineHeight: 13, indent: 10, spaceAfter: 2 },
      );
    }
  }

  const triagedFindings = sortedFindings.filter(
    (f) =>
      (f.triageStatus && f.triageStatus !== "OPEN") ||
      Boolean(f.triageNote?.trim()) ||
      Boolean(f.triageReason?.trim()) ||
      Boolean(f.suppressionStatus),
  );

  doc.addSpacer(4);
  doc.addParagraph("Finding Triage & Suppression Decisions:", {
    font: "F2",
    fontSize: 10,
    spaceAfter: 3,
  });

  if (triagedFindings.length === 0) {
    doc.addParagraph("All findings remain OPEN with no manual triage overrides recorded.", {
      fontSize: 9,
      indent: 10,
      spaceAfter: 4,
    });
  } else {
    for (const f of triagedFindings) {
      const status = f.triageStatus || f.suppressionStatus || "OPEN";
      const reason = maskOptionalText(f.triageReason);
      const note = maskOptionalText(f.triageNote);
      const expiry = f.triageExpiresAt ? ` | Expires: ${formatDateUtc(f.triageExpiresAt)}` : "";
      doc.addParagraph(
        `- [${f.severity}] ${f.type} (${formatLocation(f.fileLocation, f.lineStart, f.lineEnd)}): Status=${status}${reason ? ` | Reason=${reason}` : ""}${expiry}`,
        { fontSize: 9, lineHeight: 13, indent: 10, spaceAfter: 1 },
      );
      if (note) {
        doc.addParagraph(`Note: ${note}`, {
          fontSize: 8.5,
          lineHeight: 12,
          indent: 20,
          color: { r: 0.35, g: 0.4, b: 0.48 },
          spaceAfter: 3,
        });
      }
    }
  }

  // ── 3. Findings by Severity & Remediation ──────────────────────────────────
  doc.addSectionHeading("Findings by Severity & Remediation");

  if (sortedFindings.length === 0) {
    doc.addParagraph(
      "No security findings were detected in the latest scan of this pull request.",
      {
        indent: 8,
      },
    );
  } else {
    let findingIndex = 0;
    for (const severityBucket of SEVERITY_BUCKETS) {
      const group = sortedFindings.filter(
        (f) => (parseStoredSeverity(f.severity) ?? "INFO") === severityBucket,
      );
      if (group.length === 0) continue;

      doc.addParagraph(`${severityBucket} Severity (${group.length})`, {
        font: "F2",
        fontSize: 11,
        lineHeight: 16,
        color:
          severityBucket === "CRITICAL"
            ? { r: 0.72, g: 0.11, b: 0.11 }
            : severityBucket === "HIGH"
              ? { r: 0.76, g: 0.25, b: 0.05 }
              : { r: 0.18, g: 0.24, b: 0.32 },
        spaceAfter: 4,
      });

      for (const f of group) {
        findingIndex += 1;
        const location = formatLocation(f.fileLocation, f.lineStart, f.lineEnd);
        const status = f.triageStatus || f.suppressionStatus || "OPEN";
        const cweLabel = f.cwe ? ` | ${f.cwe}` : "";

        doc.addParagraph(`${findingIndex}. [${f.severity}] ${f.type}${cweLabel} - ${status}`, {
          font: "F2",
          fontSize: 10,
          lineHeight: 14,
          indent: 6,
          spaceAfter: 2,
        });
        doc.addKeyValue("Location", location, 12);

        const maskedExplanation = maskOptionalText(f.explanation);
        if (maskedExplanation) {
          doc.addKeyValue("Finding Details", maskedExplanation, 12);
        }

        const maskedRemediation =
          maskOptionalText(f.remediation) ?? "Follow standard security practices to resolve this.";
        doc.addKeyValue("Remediation", maskedRemediation, 12);

        const maskedSnippet = maskOptionalText(f.codeSnippet);
        if (maskedSnippet) {
          doc.addParagraph("Masked Snippet:", {
            font: "F2",
            fontSize: 9,
            lineHeight: 13,
            indent: 12,
            spaceAfter: 2,
          });
          doc.addCodeBlock(maskedSnippet, 14);
        }

        doc.addSpacer(4);
      }
    }
  }

  const built = doc.build();
  return {
    pdf: built.buffer,
    pageCount: built.pageCount,
    plainText: built.plainText,
    severityCounts,
  };
}

export interface BoundedPrPdfReportResult extends PrPdfReportResult {
  truncatedCount: number;
  totalCount: number;
}

export function buildBoundedPrPdfReport(
  input: PrPdfReportInput,
  options: { maxFindings?: number } = {},
): BoundedPrPdfReportResult {
  const bounded = boundExportFindings(input.findings, options.maxFindings ?? 200);
  const result = buildPrPdfReport({
    ...input,
    findings: bounded.findings,
  });
  return {
    ...result,
    truncatedCount: bounded.truncatedCount,
    totalCount: bounded.totalCount,
  };
}

export function renderBoundedPrHtmlSummary(
  input: PrPdfReportInput,
  options: { maxFindings?: number; maxBytes?: number } = {},
): GuardedHtmlResult {
  const bounded = boundExportFindings(input.findings, options.maxFindings ?? 200);
  const title = escapeReportHtml(input.pullRequest.title);
  const repo = escapeReportHtml(input.pullRequest.repositoryFullName);
  const rows = bounded.findings
    .map(
      (f) =>
        `<li><strong>[${escapeReportHtml(f.severity)}]</strong> ${escapeReportHtml(f.type)} (${escapeReportHtml(f.fileLocation)})</li>`,
    )
    .join("");
  const truncationNote =
    bounded.truncatedCount > 0
      ? `<p>Truncated ${bounded.truncatedCount} lower-priority findings out of ${bounded.totalCount}.</p>`
      : "";
  const rawHtml = `<section><h1>PR #${input.pullRequest.prNumber}: ${title}</h1><p>${repo}</p><ul>${rows}</ul>${truncationNote}</section>`;
  return guardReportHtmlSize(rawHtml, options.maxBytes ?? 256 * 1024);
}
