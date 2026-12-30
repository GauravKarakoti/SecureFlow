import type { ReportTokenPayload, ReportTokenScope } from "./report-token";

export type StrictTokenReason =
  | "INVALID_SIGNATURE"
  | "EXPIRED"
  | "SCOPE_MISMATCH"
  | "RESOURCE_MISMATCH"
  | "REPOSITORY_MISMATCH"
  | "MALFORMED";

export interface StrictTokenVerificationResult {
  valid: boolean;
  payload?: ReportTokenPayload;
  reason?: StrictTokenReason;
}

export interface BoundedFindingsResult<T> {
  findings: T[];
  truncatedCount: number;
  totalCount: number;
}

export interface GuardedHtmlResult {
  html: string;
  byteLength: number;
  truncated: boolean;
}

const SEVERITY_PRIORITY: Record<string, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
  INFO: 4,
};

export function mapTokenFailureReason(
  baseReason:
    "malformed_token" | "invalid_signature" | "expired_token" | "scope_mismatch" | undefined,
): StrictTokenReason {
  switch (baseReason) {
    case "invalid_signature":
      return "INVALID_SIGNATURE";
    case "expired_token":
      return "EXPIRED";
    case "scope_mismatch":
      return "SCOPE_MISMATCH";
    default:
      return "MALFORMED";
  }
}

export function enforceTokenResourceBindings(
  payload: ReportTokenPayload,
  constraints: {
    requiredScope?: ReportTokenScope;
    requiredReportId?: string;
    requiredRepositoryId?: string;
  },
): StrictTokenVerificationResult {
  if (constraints.requiredScope && payload.scope !== constraints.requiredScope) {
    return { valid: false, reason: "SCOPE_MISMATCH" };
  }
  if (constraints.requiredReportId && payload.reportId !== constraints.requiredReportId) {
    return { valid: false, reason: "RESOURCE_MISMATCH" };
  }
  if (
    constraints.requiredRepositoryId &&
    payload.repositoryId !== constraints.requiredRepositoryId
  ) {
    return { valid: false, reason: "REPOSITORY_MISMATCH" };
  }
  return { valid: true, payload };
}

export function escapeReportHtml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function boundExportFindings<T extends { severity: string }>(
  findings: readonly T[],
  maxFindings = 200,
): BoundedFindingsResult<T> {
  const safeMax = Math.max(1, maxFindings);
  const sorted = [...findings].sort((a, b) => {
    const rankA = SEVERITY_PRIORITY[a.severity.toUpperCase()] ?? 99;
    const rankB = SEVERITY_PRIORITY[b.severity.toUpperCase()] ?? 99;
    return rankA - rankB;
  });

  if (sorted.length <= safeMax) {
    return {
      findings: sorted,
      truncatedCount: 0,
      totalCount: sorted.length,
    };
  }

  return {
    findings: sorted.slice(0, safeMax),
    truncatedCount: sorted.length - safeMax,
    totalCount: sorted.length,
  };
}

export function guardReportHtmlSize(html: string, maxBytes = 256 * 1024): GuardedHtmlResult {
  const safeMax = Math.max(128, maxBytes);
  const fullBytes = Buffer.byteLength(html, "utf8");
  if (fullBytes <= safeMax) {
    return { html, byteLength: fullBytes, truncated: false };
  }

  const notice = "<!-- truncated: report export exceeded byte limit -->";
  const noticeBytes = Buffer.byteLength(notice, "utf8");
  const budget = Math.max(0, safeMax - noticeBytes);

  let slice = Buffer.from(html, "utf8").subarray(0, budget).toString("utf8");
  // Avoid cutting inside an incomplete HTML tag
  const lastOpen = slice.lastIndexOf("<");
  const lastClose = slice.lastIndexOf(">");
  if (lastOpen > lastClose) {
    slice = slice.slice(0, lastOpen);
  }

  const guarded = `${slice}${notice}`;
  return {
    html: guarded,
    byteLength: Buffer.byteLength(guarded, "utf8"),
    truncated: true,
  };
}
