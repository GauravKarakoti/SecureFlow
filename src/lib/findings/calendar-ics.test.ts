import { describe, expect, it } from "vitest";
import {
  buildRemediationCalendarIcs,
  foldIcsLine,
  isCompletedFindingStatus,
  resolveFindingDueDate,
  type CalendarFindingInput,
} from "./calendar-ics";

describe("remediation calendar ICS generator (#3077)", () => {
  const baseDate = new Date("2026-12-01T10:00:00.000Z");

  const sampleFindings: CalendarFindingInput[] = [
    {
      id: "find-crit-1",
      type: "SECRET",
      severity: "CRITICAL",
      cwe: "CWE-798",
      fileLocation: "src/config/ghp_NeverLeakInTypeOrFile.ts",
      lineStart: 12,
      createdAt: baseDate,
      triageStatus: "OPEN",
      repositoryId: "repo-1",
      repositoryFullName: "acme/api-gateway",
      assigneeId: "user-alice",
      assigneeName: "Alice",
      pullRequestNumber: 44,
    },
    {
      id: "find-high-2",
      type: "SQL Injection",
      severity: "HIGH",
      cwe: "CWE-89",
      fileLocation: "src/db/users.ts",
      lineStart: 88,
      createdAt: baseDate,
      triageStatus: "PENDING_APPROVAL",
      repositoryId: "repo-2",
      repositoryFullName: "acme/billing-service",
      assigneeId: "user-bob",
      assigneeName: "Bob",
      pullRequestNumber: 19,
    },
    {
      id: "find-resolved-3",
      type: "XSS",
      severity: "HIGH",
      fileLocation: "src/views/profile.tsx",
      createdAt: baseDate,
      triageStatus: "RESOLVED",
      repositoryId: "repo-1",
      repositoryFullName: "acme/api-gateway",
      assigneeId: "user-alice",
    },
    {
      id: "find-dismissed-4",
      type: "SSRF",
      severity: "CRITICAL",
      fileLocation: "src/proxy.ts",
      createdAt: baseDate,
      triageStatus: "DISMISSED",
      repositoryId: "repo-1",
      repositoryFullName: "acme/api-gateway",
      assigneeId: "user-alice",
    },
    {
      id: "find-info-5",
      type: "Informational Note",
      severity: "INFO",
      fileLocation: "README.md",
      createdAt: baseDate,
      triageStatus: "OPEN",
      repositoryId: "repo-1",
      repositoryFullName: "acme/api-gateway",
      assigneeId: "user-alice",
    },
  ];

  it("produces RFC 5545 CRLF ICS compatible with Google Calendar, Outlook, and Apple Calendar", () => {
    const ics = buildRemediationCalendarIcs(sampleFindings, {
      baseUrl: "https://secureflow.example.com",
      now: new Date("2026-12-02T00:00:00.000Z"),
    });

    expect(ics.endsWith("\r\n")).toBe(true);
    expect(ics).toContain("BEGIN:VCALENDAR\r\n");
    expect(ics).toContain("VERSION:2.0\r\n");
    expect(ics).toContain("CALSCALE:GREGORIAN\r\n");
    expect(ics).toContain("METHOD:PUBLISH\r\n");
    expect(ics).toContain("X-WR-CALNAME:SecureFlow Remediation Due Dates\r\n");
    expect(ics).toContain("X-PUBLISHED-TTL:PT1H\r\n");
    expect(ics).toContain("END:VCALENDAR\r\n");

    // Unfold lines for logical content assertions
    const unfolded = ics.replace(/\r\n /g, "");

    // Open & pending-approval items included; completed & INFO (no due date) omitted
    expect(unfolded).toContain("UID:finding-find-crit-1@secureflow.local");
    expect(unfolded).toContain("UID:finding-find-high-2@secureflow.local");
    expect(unfolded).not.toContain("find-resolved-3");
    expect(unfolded).not.toContain("find-dismissed-4");
    expect(unfolded).not.toContain("find-info-5");

    // CRITICAL defaults to 3 days -> 2026-12-04 -> DTEND 2026-12-05
    expect(unfolded).toContain("DTSTART;VALUE=DATE:20261204");
    expect(unfolded).toContain("DTEND;VALUE=DATE:20261205");

    // Contains severity, repository, and finding link
    expect(unfolded).toContain("SUMMARY:[CRITICAL] acme/api-gateway - SECRET due");
    expect(unfolded).toContain("URL:https://secureflow.example.com/dashboard/findings/find-crit-1");
    expect(unfolded).toContain("Severity: CRITICAL");
    expect(unfolded).toContain("Repository: acme/api-gateway");
    expect(unfolded).toContain("https://secureflow.example.com/dashboard/findings/find-crit-1");
  });

  it("folds lines longer than 75 UTF-8 octets per RFC 5545", () => {
    const longLine = `DESCRIPTION:${"x".repeat(200)}`;
    const folded = foldIcsLine(longLine);
    const physicalLines = folded.split("\r\n");

    expect(physicalLines.length).toBeGreaterThan(2);
    for (const part of physicalLines) {
      expect(Buffer.byteLength(part, "utf8")).toBeLessThanOrEqual(75);
    }
    expect(physicalLines.slice(1).every((line) => line.startsWith(" "))).toBe(true);
  });

  it("filters events by repository and owner", () => {
    const repoOnly = buildRemediationCalendarIcs(sampleFindings, {
      repositoryId: "repo-2",
    }).replace(/\r\n /g, "");
    expect(repoOnly).toContain("find-high-2");
    expect(repoOnly).not.toContain("find-crit-1");

    const ownerOnly = buildRemediationCalendarIcs(sampleFindings, {
      ownerId: "user-alice",
    }).replace(/\r\n /g, "");
    expect(ownerOnly).toContain("find-crit-1");
    expect(ownerOnly).not.toContain("find-high-2");
  });

  it("never includes secret values in generated calendar events", () => {
    const rawToken = "ghp_SuperSecretTokenNeverExpose123456";
    const sensitiveFinding: CalendarFindingInput = {
      id: "find-secret-99",
      type: `Leaked token ${rawToken}`,
      severity: "CRITICAL",
      fileLocation: `src/${rawToken}.ts`,
      createdAt: baseDate,
      triageStatus: "OPEN",
      repositoryId: "repo-1",
      repositoryFullName: "acme/private-app",
    };

    const ics = buildRemediationCalendarIcs([sensitiveFinding]).replace(/\r\n /g, "");
    expect(ics).not.toContain(rawToken);
  });

  it("computes due dates and completed status helpers accurately", () => {
    expect(resolveFindingDueDate("CRITICAL", baseDate)?.toISOString()).toBe(
      "2026-12-04T10:00:00.000Z",
    );
    expect(resolveFindingDueDate("INFO", baseDate)).toBeNull();
    expect(isCompletedFindingStatus("RESOLVED", null)).toBe(true);
    expect(isCompletedFindingStatus("FALSE_POSITIVE", null)).toBe(true);
    expect(isCompletedFindingStatus("OPEN", "SUPPRESSED")).toBe(true);
    expect(isCompletedFindingStatus("OPEN", null)).toBe(false);
  });
});
