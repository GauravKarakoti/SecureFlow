import { AGE_TARGETS } from "@/lib/findings/age";
import { maskSecrets } from "@/lib/armor/secret-masking";
import { scrubCredentials } from "@/lib/redaction";

export const COMPLETED_TRIAGE_STATUSES = new Set([
  "RESOLVED",
  "DISMISSED",
  "FALSE_POSITIVE",
  "IGNORED",
  "FIXED",
  "WONT_FIX",
  "ACCEPTED_RISK",
  "SUPPRESSED",
]);

export interface CalendarFindingInput {
  id: string;
  type: string;
  severity: string;
  cwe?: string | null;
  fileLocation: string;
  lineStart?: number | null;
  createdAt: Date | string;
  triageStatus?: string | null;
  suppressionStatus?: string | null;
  repositoryId: string;
  repositoryFullName: string;
  assigneeId?: string | null;
  assigneeName?: string | null;
  pullRequestNumber?: number | null;
}

export interface BuildRemediationCalendarOptions {
  baseUrl?: string;
  repositoryId?: string | null;
  ownerId?: string | null;
  calendarName?: string;
  now?: Date;
  ageTargets?: Record<string, number | null>;
}

const SEVERITY_PRIORITY: Record<string, number> = {
  CRITICAL: 1,
  HIGH: 3,
  MEDIUM: 5,
  LOW: 9,
  INFO: 9,
};

const SEVERITY_RANK: Record<string, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
  INFO: 0,
};

/**
 * Returns `true` when a finding has been completed/resolved/dismissed/suppressed
 * and must therefore be removed from the remediation due-date calendar feed.
 */
export function isCompletedFindingStatus(
  triageStatus?: string | null,
  suppressionStatus?: string | null,
): boolean {
  if (suppressionStatus && suppressionStatus.trim().toUpperCase() === "SUPPRESSED") {
    return true;
  }
  if (!triageStatus) return false;
  return COMPLETED_TRIAGE_STATUSES.has(triageStatus.trim().toUpperCase());
}

/**
 * Computes the remediation due date from finding severity + creation timestamp.
 * Findings without a configured SLA target (e.g. `INFO`) return `null` and are omitted.
 */
export function resolveFindingDueDate(
  severity: string,
  createdAt: Date | string | null | undefined,
  targets: Record<string, number | null> = AGE_TARGETS,
): Date | null {
  if (!createdAt) return null;
  const created = createdAt instanceof Date ? createdAt : new Date(createdAt);
  if (Number.isNaN(created.getTime())) return null;

  const normalizedSeverity = String(severity || "")
    .trim()
    .toUpperCase();
  const targetDays = targets[normalizedSeverity] ?? null;
  if (targetDays === null || !Number.isFinite(targetDays) || targetDays <= 0) {
    return null;
  }

  return new Date(created.getTime() + targetDays * 24 * 60 * 60 * 1000);
}

/**
 * Sanitizes text inserted into calendar properties so credentials or secrets
 * can never appear in `.ics` events.
 */
export function sanitizeCalendarText(value: string | null | undefined): string {
  if (!value || typeof value !== "string") return "";
  return scrubCredentials(maskSecrets(value)).trim();
}

/**
 * Escapes RFC 5545 TEXT property values (`\\`, `;`, `,`, and newlines).
 */
export function escapeIcsText(value: string): string {
  return value
    .replace(/\\/g, "\\\\")
    .replace(/\r\n/g, "\n")
    .replace(/\r/g, "\n")
    .replace(/;/g, "\\;")
    .replace(/,/g, "\\,")
    .replace(/\n/g, "\\n");
}

/**
 * Folds an RFC 5545 content line at <= 75 UTF-8 octets using `\r\n `.
 */
export function foldIcsLine(line: string): string {
  if (Buffer.byteLength(line, "utf8") <= 75) {
    return line;
  }

  const parts: string[] = [];
  let current = "";
  let currentBytes = 0;
  let maxBytes = 75;

  for (const ch of line) {
    const chBytes = Buffer.byteLength(ch, "utf8");
    if (currentBytes + chBytes > maxBytes && current.length > 0) {
      parts.push(current);
      current = ` ${ch}`;
      currentBytes = 1 + chBytes;
      maxBytes = 75;
    } else {
      current += ch;
      currentBytes += chBytes;
    }
  }

  if (current.length > 0) {
    parts.push(current);
  }

  return parts.join("\r\n");
}

/**
 * Formats a `Date` as an RFC 5545 UTC `DATE` value (`YYYYMMDD`).
 */
export function formatIcsDate(date: Date): string {
  const year = date.getUTCFullYear();
  const month = String(date.getUTCMonth() + 1).padStart(2, "0");
  const day = String(date.getUTCDate()).padStart(2, "0");
  return `${year}${month}${day}`;
}

/**
 * Formats a `Date` as an RFC 5545 UTC `DATE-TIME` value (`YYYYMMDDTHHMMSSZ`).
 */
export function formatIcsUtcDateTime(date: Date): string {
  const datePart = formatIcsDate(date);
  const hours = String(date.getUTCHours()).padStart(2, "0");
  const minutes = String(date.getUTCMinutes()).padStart(2, "0");
  const seconds = String(date.getUTCSeconds()).padStart(2, "0");
  return `${datePart}T${hours}${minutes}${seconds}Z`;
}

function addUtcDays(date: Date, days: number): Date {
  return new Date(Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), date.getUTCDate() + days));
}

function formatDueIsoDate(date: Date): string {
  const year = date.getUTCFullYear();
  const month = String(date.getUTCMonth() + 1).padStart(2, "0");
  const day = String(date.getUTCDate()).padStart(2, "0");
  return `${year}-${month}-${day}`;
}

function normalizeBaseUrl(rawBaseUrl?: string): string {
  const fallback = "https://app.secureflow.local";
  if (!rawBaseUrl) return fallback;
  const trimmed = rawBaseUrl.trim().replace(/\/+$/, "");
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
      return parsed.origin;
    }
  } catch {
    // Fallback cleanly
  }
  return fallback;
}

/**
 * Filters active findings with due dates by repository and owner, then renders
 * an RFC 5545 `.ics` calendar compatible with Google Calendar, Outlook, and Apple Calendar.
 *
 * Security invariant: code snippets and raw secret values are never included.
 */
export function buildRemediationCalendarIcs(
  findings: readonly CalendarFindingInput[],
  options: BuildRemediationCalendarOptions = {},
): string {
  const baseUrl = normalizeBaseUrl(options.baseUrl);
  const now = options.now ?? new Date();
  const dtStamp = formatIcsUtcDateTime(now);
  const targets = options.ageTargets ?? AGE_TARGETS;
  const calendarName = sanitizeCalendarText(
    options.calendarName || "SecureFlow Remediation Due Dates",
  );

  const repoFilter = options.repositoryId?.trim() || null;
  const ownerFilter = options.ownerId?.trim() || null;

  interface ScheduledEvent {
    finding: CalendarFindingInput;
    dueDate: Date;
    severity: string;
  }

  const scheduled: ScheduledEvent[] = [];

  for (const finding of findings) {
    if (isCompletedFindingStatus(finding.triageStatus, finding.suppressionStatus)) {
      continue;
    }
    if (repoFilter && finding.repositoryId !== repoFilter) {
      continue;
    }
    if (ownerFilter === "unassigned") {
      if (finding.assigneeId) continue;
    } else if (ownerFilter && finding.assigneeId !== ownerFilter) {
      continue;
    }

    const dueDate = resolveFindingDueDate(finding.severity, finding.createdAt, targets);
    if (!dueDate) {
      continue;
    }

    scheduled.push({
      finding,
      dueDate,
      severity: String(finding.severity || "MEDIUM")
        .trim()
        .toUpperCase(),
    });
  }

  scheduled.sort((a, b) => {
    const timeDiff = a.dueDate.getTime() - b.dueDate.getTime();
    if (timeDiff !== 0) return timeDiff;
    const sevDiff = (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0);
    if (sevDiff !== 0) return sevDiff;
    return a.finding.id.localeCompare(b.finding.id);
  });

  const lines: string[] = [
    "BEGIN:VCALENDAR",
    "VERSION:2.0",
    "PRODID:-//SecureFlow//Remediation Due Dates//EN",
    "CALSCALE:GREGORIAN",
    "METHOD:PUBLISH",
    `X-WR-CALNAME:${escapeIcsText(calendarName)}`,
    "X-WR-TIMEZONE:UTC",
    "X-PUBLISHED-TTL:PT1H",
    "REFRESH-INTERVAL;VALUE=DURATION:PT1H",
  ];

  for (const { finding, dueDate, severity } of scheduled) {
    const repoName = sanitizeCalendarText(finding.repositoryFullName) || "repository";
    const findingType = sanitizeCalendarText(finding.type) || "Security Finding";
    const fileLoc = sanitizeCalendarText(finding.fileLocation) || "unknown file";
    const locationWithLine =
      finding.lineStart != null && Number.isFinite(finding.lineStart)
        ? `${fileLoc}:${finding.lineStart}`
        : fileLoc;
    const findingUrl = `${baseUrl}/dashboard/findings/${encodeURIComponent(finding.id)}`;

    const summary = `[${severity}] ${repoName} - ${findingType} due`;

    const descParts = [
      `Severity: ${severity}`,
      `Repository: ${repoName}`,
      `Type: ${findingType}`,
      `File: ${locationWithLine}`,
    ];
    if (finding.cwe) {
      descParts.push(`CWE: ${sanitizeCalendarText(finding.cwe)}`);
    }
    if (finding.pullRequestNumber != null) {
      descParts.push(`Pull Request: #${finding.pullRequestNumber}`);
    }
    if (finding.assigneeName) {
      descParts.push(`Owner: ${sanitizeCalendarText(finding.assigneeName)}`);
    }
    descParts.push(`Due Date: ${formatDueIsoDate(dueDate)}`);
    descParts.push(`Finding: ${findingUrl}`);

    const dtStart = formatIcsDate(dueDate);
    const dtEnd = formatIcsDate(addUtcDays(dueDate, 1));
    const priority = SEVERITY_PRIORITY[severity] ?? 5;

    lines.push(
      "BEGIN:VEVENT",
      `UID:finding-${escapeIcsText(finding.id)}@secureflow.local`,
      `DTSTAMP:${dtStamp}`,
      `DTSTART;VALUE=DATE:${dtStart}`,
      `DTEND;VALUE=DATE:${dtEnd}`,
      `SUMMARY:${escapeIcsText(summary)}`,
      `DESCRIPTION:${escapeIcsText(descParts.join("\n"))}`,
      `URL:${findingUrl}`,
      "STATUS:CONFIRMED",
      `PRIORITY:${priority}`,
      `CATEGORIES:${escapeIcsText(severity)},${escapeIcsText(repoName)}`,
      "END:VEVENT",
    );
  }

  lines.push("END:VCALENDAR");

  return `${lines.map(foldIcsLine).join("\r\n")}\r\n`;
}
