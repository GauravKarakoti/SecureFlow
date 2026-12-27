import { beforeEach, describe, expect, it, vi } from "vitest";

const prismaMock = vi.hoisted(() => ({
  repository: { findMany: vi.fn() },
  finding: { findMany: vi.fn() },
  findingTriage: { findMany: vi.fn() },
}));

vi.mock("@/lib/prisma", () => ({ default: prismaMock }));

import {
  aggregatePromptVersionDismissals,
  aggregateRuleDismissals,
  classifyRuleTriageOutcome,
  fetchRuleDismissalAnalytics,
  LOW_CONFIDENCE_THRESHOLD,
  resolveFindingRuleIdentity,
  resolveRuleAnalyticsDateBounds,
  type RawRuleFindingRow,
  type RawRuleTriageRow,
} from "./rule-dismissal";

describe("Rule Dismissal Aggregation (#2921)", () => {
  beforeEach(() => {
    prismaMock.repository.findMany.mockReset();
    prismaMock.finding.findMany.mockReset();
    prismaMock.findingTriage.findMany.mockReset();
  });

  it("resolves rule IDs and deterministic/AI sources accurately", () => {
    expect(
      resolveFindingRuleIdentity({
        type: "VULNERABILITY",
        complianceTags: ["CWE-89", "RULE:SEC_SQLI_RAW"],
      }),
    ).toEqual({ ruleId: "SEC_SQLI_RAW", source: "deterministic" });

    expect(
      resolveFindingRuleIdentity({
        type: "MISCONFIG",
        complianceTags: ["IAC-S3-PUBLIC"],
      }),
    ).toEqual({ ruleId: "IAC-S3-PUBLIC", source: "deterministic" });

    expect(
      resolveFindingRuleIdentity({
        type: "VULNERABILITY",
        cwe: "cwe-79",
        tag: "PR",
      }),
    ).toEqual({ ruleId: "VULNERABILITY (CWE-79)", source: "ai" });
  });

  it("classifies triage outcomes cleanly into false-positive dismissals vs confirmed/fixed", () => {
    expect(classifyRuleTriageOutcome({ status: "FALSE_POSITIVE" })).toBe("dismissed_fp");
    expect(classifyRuleTriageOutcome({ status: "IGNORED" })).toBe("dismissed_fp");
    expect(
      classifyRuleTriageOutcome({ status: "DISMISSED", dismissalReason: "FALSE_POSITIVE" }),
    ).toBe("dismissed_fp");
    expect(
      classifyRuleTriageOutcome({ status: "DISMISSED", dismissalReason: "ACCEPTED_RISK" }),
    ).toBe("other_dismissed");
    expect(classifyRuleTriageOutcome({ status: "RESOLVED", resolvedAt: new Date() })).toBe(
      "confirmed_or_fixed",
    );
    expect(classifyRuleTriageOutcome({ status: "CONFIRMED" })).toBe("confirmed_or_fixed");
    expect(classifyRuleTriageOutcome(null)).toBe("open");
  });

  it("aggregates findings per rule ID, sorts by dismissal rate desc, and marks low-confidence rules", () => {
    expect(LOW_CONFIDENCE_THRESHOLD).toBe(5);

    const makeFinding = (
      idx: number,
      overrides: Partial<RawRuleFindingRow>,
    ): RawRuleFindingRow => ({
      id: `f-${idx}`,
      type: "VULNERABILITY",
      severity: "HIGH",
      fingerprint: `fp-${idx}`,
      createdAt: new Date("2026-12-10T10:00:00Z"),
      repositoryId: "repo-1",
      ...overrides,
    });

    // Rule A (SEC_NOISY): 6 findings, 5 dismissed FP (83.3%), 1 resolved -> high confidence
    // Rule B (AI VULN CWE-79): 2 findings, 2 dismissed FP (100%) -> low confidence (<5)
    // Rule C (PATTERN-EXEC): 5 findings, 1 dismissed FP (20%), 4 resolved -> high confidence
    const findings: RawRuleFindingRow[] = [
      ...Array.from({ length: 6 }, (_, i) => makeFinding(i + 1, { complianceTags: ["SEC_NOISY"] })),
      ...Array.from({ length: 2 }, (_, i) =>
        makeFinding(100 + i, { type: "VULNERABILITY", cwe: "CWE-79" }),
      ),
      ...Array.from({ length: 5 }, (_, i) =>
        makeFinding(200 + i, { complianceTags: ["PATTERN-EXEC"] }),
      ),
    ];

    const triages: RawRuleTriageRow[] = [
      // SEC_NOISY: 5 FP + 1 RESOLVED
      ...[1, 2, 3, 4, 5].map((i) => ({
        repositoryId: "repo-1",
        fingerprint: `fp-${i}`,
        status: "DISMISSED",
        dismissalReason: "FALSE_POSITIVE",
      })),
      { repositoryId: "repo-1", fingerprint: "fp-6", status: "RESOLVED" },
      // CWE-79: 2 FALSE_POSITIVE
      { repositoryId: "repo-1", fingerprint: "fp-100", status: "FALSE_POSITIVE" },
      { repositoryId: "repo-1", fingerprint: "fp-101", status: "FALSE_POSITIVE" },
      // PATTERN-EXEC: 1 FP + 4 RESOLVED
      { repositoryId: "repo-1", fingerprint: "fp-200", status: "FALSE_POSITIVE" },
      ...[201, 202, 203, 204].map((i) => ({
        repositoryId: "repo-1",
        fingerprint: `fp-${i}`,
        status: "RESOLVED",
      })),
    ];

    const rows = aggregateRuleDismissals(findings, triages);
    expect(rows.map((r) => r.ruleId)).toEqual([
      "VULNERABILITY (CWE-79)",
      "SEC_NOISY",
      "PATTERN-EXEC",
    ]);

    expect(rows[0]).toMatchObject({
      ruleId: "VULNERABILITY (CWE-79)",
      source: "ai",
      totalCount: 2,
      dismissedFalsePositiveCount: 2,
      confirmedOrFixedCount: 0,
      dismissalRate: 100,
      lowConfidence: true,
    });
    expect(rows[1]).toMatchObject({
      ruleId: "SEC_NOISY",
      source: "deterministic",
      totalCount: 6,
      dismissedFalsePositiveCount: 5,
      confirmedOrFixedCount: 1,
      dismissalRate: 83.3,
      lowConfidence: false,
    });
    expect(rows[2]).toMatchObject({
      ruleId: "PATTERN-EXEC",
      source: "deterministic",
      totalCount: 5,
      dismissedFalsePositiveCount: 1,
      confirmedOrFixedCount: 4,
      dismissalRate: 20,
      lowConfidence: false,
    });
  });

  it("validates custom from/to date bounds and rolling windows", () => {
    const now = new Date("2026-12-18T12:00:00Z");
    const rolling = resolveRuleAnalyticsDateBounds({ days: 7, now });
    expect(rolling.valid).toBe(true);
    expect(rolling.days).toBe(7);
    expect(rolling.startDate.toISOString()).toBe("2026-12-12T00:00:00.000Z");
    expect(rolling.endDate.toISOString()).toBe("2026-12-18T23:59:59.999Z");

    const custom = resolveRuleAnalyticsDateBounds({
      from: "2026-11-01",
      to: "2026-11-30",
      now,
    });
    expect(custom.valid).toBe(true);
    expect(custom.days).toBeNull();
    expect(custom.startDate.toISOString()).toBe("2026-11-01T00:00:00.000Z");
    expect(custom.endDate.toISOString()).toBe("2026-11-30T23:59:59.999Z");

    expect(resolveRuleAnalyticsDateBounds({ from: "2026-02-30" }).valid).toBe(false);
    expect(resolveRuleAnalyticsDateBounds({ from: "2026-12-10", to: "2026-12-01" }).valid).toBe(
      false,
    );
  });

  it("scopes queries strictly to the user's owned repositories and blocks cross-tenant repo access", async () => {
    prismaMock.repository.findMany.mockResolvedValue([
      { id: "repo-owned-1", fullName: "alice/api" },
      { id: "repo-owned-2", fullName: "alice/web" },
    ]);

    // Unowned repository requested -> must not query other user's findings/triages
    const unownedRes = await fetchRuleDismissalAnalytics("user-alice", {
      repositoryId: "repo-bob-private",
    });
    expect(unownedRes.rules).toEqual([]);
    expect(unownedRes.repositories).toHaveLength(2);
    expect(prismaMock.finding.findMany).not.toHaveBeenCalled();

    // Owned repository requested -> queries strictly filter by userId + repositoryId
    prismaMock.finding.findMany.mockResolvedValue([
      {
        id: "f-1",
        type: "SECRET",
        severity: "HIGH",
        fingerprint: "fp-1",
        cwe: "CWE-798",
        tag: null,
        complianceTags: ["SEC_ENV_KEY"],
        suppressionStatus: null,
        suppressionRuleId: null,
        createdAt: new Date("2026-12-15T10:00:00Z"),
        scanResult: { pullRequest: { repositoryId: "repo-owned-1" } },
      },
    ]);
    prismaMock.findingTriage.findMany.mockResolvedValue([
      {
        repositoryId: "repo-owned-1",
        fingerprint: "fp-1",
        status: "FALSE_POSITIVE",
        dismissalReason: "FALSE_POSITIVE",
        resolvedAt: null,
      },
    ]);

    const res = await fetchRuleDismissalAnalytics("user-alice", {
      repositoryId: "repo-owned-1",
      days: 30,
      now: new Date("2026-12-18T10:00:00Z"),
    });

    expect(prismaMock.repository.findMany).toHaveBeenCalledWith(
      expect.objectContaining({ where: { userId: "user-alice" } }),
    );
    expect(prismaMock.finding.findMany).toHaveBeenCalledWith(
      expect.objectContaining({
        where: expect.objectContaining({
          scanResult: { pullRequest: { repository: { id: "repo-owned-1", userId: "user-alice" } } },
        }),
      }),
    );
    expect(prismaMock.findingTriage.findMany).toHaveBeenCalledWith(
      expect.objectContaining({
        where: { repositoryId: "repo-owned-1", repository: { userId: "user-alice" } },
      }),
    );
    expect(res.rules).toHaveLength(1);
    expect(res.rules[0]).toMatchObject({
      ruleId: "SEC_ENV_KEY",
      totalCount: 1,
      dismissedFalsePositiveCount: 1,
      dismissalRate: 100,
      lowConfidence: true,
    });
    expect(res.promptVersions).toHaveLength(1);
    expect(res.promptVersions?.[0]).toMatchObject({
      promptVersion: "unknown",
      totalCount: 1,
      dismissedFalsePositiveCount: 1,
      dismissalRate: 100,
      confirmationRate: 0,
    });
  });

  it("groups dismissal and confirmation rates by prompt version and maps null to unknown (#3202)", () => {
    const findings: RawRuleFindingRow[] = [
      {
        id: "f1",
        type: "VULNERABILITY",
        severity: "HIGH",
        fingerprint: "fp-1",
        promptVersion: "2026-12-15.1",
        createdAt: new Date("2026-12-16T00:00:00Z"),
        repositoryId: "repo-1",
      },
      {
        id: "f2",
        type: "VULNERABILITY",
        severity: "HIGH",
        fingerprint: "fp-2",
        scanPromptVersion: "2026-12-15.1",
        createdAt: new Date("2026-12-16T00:00:00Z"),
        repositoryId: "repo-1",
      },
      {
        id: "f3",
        type: "SECRET",
        severity: "CRITICAL",
        fingerprint: "fp-3",
        promptVersion: null,
        scanPromptVersion: null,
        createdAt: new Date("2026-12-01T00:00:00Z"),
        repositoryId: "repo-1",
      },
    ];
    const triages: RawRuleTriageRow[] = [
      {
        repositoryId: "repo-1",
        fingerprint: "fp-1",
        status: "RESOLVED",
      },
      {
        repositoryId: "repo-1",
        fingerprint: "fp-2",
        status: "DISMISSED",
        dismissalReason: "FALSE_POSITIVE",
      },
      {
        repositoryId: "repo-1",
        fingerprint: "fp-3",
        status: "DISMISSED",
        dismissalReason: "FALSE_POSITIVE",
      },
    ];

    const grouped = aggregatePromptVersionDismissals(findings, triages, {
      minFindingsForConfidence: 2,
    });

    expect(grouped).toHaveLength(2);
    expect(grouped[0]).toMatchObject({
      promptVersion: "2026-12-15.1",
      totalCount: 2,
      dismissedFalsePositiveCount: 1,
      confirmedOrFixedCount: 1,
      dismissalRate: 50,
      confirmationRate: 50,
      lowConfidence: false,
    });
    expect(grouped[1]).toMatchObject({
      promptVersion: "unknown",
      totalCount: 1,
      dismissedFalsePositiveCount: 1,
      confirmedOrFixedCount: 0,
      dismissalRate: 100,
      confirmationRate: 0,
      lowConfidence: true,
    });
  });
});
