import { describe, expect, it } from "vitest";
import { prioritizeDigestFindings } from "./digest-prioritizer";
import { buildPrioritizedDigestHighlights } from "./digest-service";

describe("Security Digest Prioritizer (#2322)", () => {
  it("deduplicates repeated fingerprints per repo and ranks by severity, SLA breach, and frequency", () => {
    const result = prioritizeDigestFindings(
      [
        {
          id: "f1",
          repositoryId: "r1",
          fingerprint: "fp-xss",
          type: "XSS",
          severity: "MEDIUM",
          fileLocation: "src/a.tsx",
          createdAt: "2026-11-25T10:00:00.000Z",
        },
        {
          id: "f2",
          repositoryId: "r1",
          fingerprint: "fp-xss",
          type: "XSS",
          severity: "HIGH",
          fileLocation: "src/a.tsx",
          createdAt: "2026-11-20T10:00:00.000Z",
          slaBreached: true,
        },
        {
          id: "f3",
          repositoryId: "r1",
          fingerprint: "fp-crit",
          type: "SQL_INJECTION",
          severity: "CRITICAL",
          fileLocation: "src/db.ts",
          createdAt: "2026-11-26T10:00:00.000Z",
        },
        {
          id: "f4",
          repositoryId: "r2",
          fingerprint: "fp-xss", // Same fingerprint in different repo -> distinct item
          type: "XSS",
          severity: "LOW",
          fileLocation: "src/b.tsx",
          createdAt: "2026-11-27T10:00:00.000Z",
        },
      ],
      { maxItems: 2 },
    );

    expect(result.totalUniqueFindings).toBe(3);
    expect(result.overflowCount).toBe(1);
    expect(result.slaBreachedCount).toBe(1);
    expect(result.items).toHaveLength(2);

    // fp-xss in r1 escalated to HIGH (60) + SLA breach (50) + 1 repeat (5) = 115 > CRITICAL (100)
    expect(result.items[0]).toMatchObject({
      dedupeKey: "r1::fp-xss",
      severity: "HIGH",
      occurrenceCount: 2,
      earliestDetectedAt: "2026-11-20T10:00:00.000Z",
      slaBreached: true,
      priorityScore: 115,
    });
    expect(result.items[1].dedupeKey).toBe("r1::fp-crit");
  });

  it("integrates with digest-service via buildPrioritizedDigestHighlights", () => {
    const res = buildPrioritizedDigestHighlights(
      [
        {
          id: "x1",
          repositoryId: "r1",
          type: "SECRET",
          severity: "CRITICAL",
          fileLocation: ".env",
          createdAt: "2026-11-28T00:00:00.000Z",
        },
      ],
      5,
    );
    expect(res.items).toHaveLength(1);
    expect(res.countsBySeverity.CRITICAL).toBe(1);
  });
});
