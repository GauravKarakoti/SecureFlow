import { describe, it, expect, vi, beforeEach } from "vitest";
import {
  aggregateOpenVsFixed,
  aggregateRecentScans,
  aggregateTriggeredPolicies,
  deduplicateRepositoryFindings,
  fetchRepositoryOverview,
  type RawDetailFindingRecord,
  type RawPolicyTemplateRecord,
  type RawRecentScanRecord,
} from "./detail-service";
import { clearAllCachedRepoHealth } from "./health-cache";

vi.mock("@/lib/prisma", () => ({
  default: {
    repository: {
      findFirst: vi.fn(),
      findMany: vi.fn(),
    },
    findingTriage: {
      findMany: vi.fn(),
    },
    pullRequest: {
      findMany: vi.fn(),
      groupBy: vi.fn(),
    },
    scanResult: {
      findMany: vi.fn(),
      count: vi.fn(),
    },
    finding: {
      findMany: vi.fn(),
    },
    policyTemplate: {
      findMany: vi.fn(),
    },
  },
}));

import prisma from "@/lib/prisma";

describe("repository detail aggregation service (#2601)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    clearAllCachedRepoHealth();
  });

  describe("deduplicateRepositoryFindings & aggregateOpenVsFixed", () => {
    it("deduplicates re-scanned findings by fingerprint and computes open, fixed, and dismissed counts", () => {
      const earlier = new Date("2026-11-01T10:00:00Z");
      const later = new Date("2026-11-02T10:00:00Z");

      const findings: RawDetailFindingRecord[] = [
        {
          id: "f-old-1",
          type: "SECRET",
          severity: "HIGH",
          fileLocation: "src/config.ts",
          explanation: "Hardcoded API token detected",
          fingerprint: "fp-secret-1",
          createdAt: earlier,
        },
        {
          id: "f-new-1",
          type: "SECRET",
          severity: "CRITICAL",
          fileLocation: "src/config.ts",
          explanation: "Hardcoded API token detected",
          fingerprint: "fp-secret-1", // duplicate fingerprint upgraded to CRITICAL
          createdAt: later,
        },
        {
          id: "f-fixed-2",
          type: "VULNERABILITY",
          severity: "HIGH",
          fileLocation: "src/db.ts",
          explanation: "Unsanitized SQL query built with string interpolation",
          fingerprint: "fp-sql-2",
          createdAt: later,
        },
        {
          id: "f-fp-3",
          type: "MISCONFIG",
          severity: "LOW",
          fileLocation: "Dockerfile",
          explanation: "Container runs as root",
          fingerprint: "fp-fp-3",
          createdAt: later,
        },
      ];

      const unique = deduplicateRepositoryFindings(findings);
      expect(unique).toHaveLength(3);
      expect(unique.find((f) => f.fingerprint === "fp-secret-1")?.severity).toBe("CRITICAL");

      const counts = aggregateOpenVsFixed(unique, [
        { fingerprint: "fp-sql-2", status: "RESOLVED" },
        { fingerprint: "fp-fp-3", status: "FALSE_POSITIVE" },
      ]);

      expect(counts).toEqual({
        open: 1,
        fixed: 1,
        dismissed: 1,
        total: 3,
        fixRate: 50,
      });
    });

    it("returns zeroes when a repository has no findings", () => {
      expect(aggregateOpenVsFixed([], [])).toEqual({
        open: 0,
        fixed: 0,
        dismissed: 0,
        total: 0,
        fixRate: 0,
      });
    });
  });

  describe("aggregateRecentScans", () => {
    it("maps recent scan records with duration fallback and finding counts", () => {
      const rows: RawRecentScanRecord[] = [
        {
          id: "scan-1",
          headSha: "abc1234567890",
          riskScore: 82,
          policyDecision: "BLOCK",
          scanType: "PR",
          startedAt: new Date("2026-11-10T10:00:00Z"),
          completedAt: new Date("2026-11-10T10:00:05Z"),
          durationMs: null,
          createdAt: new Date("2026-11-10T10:00:05Z"),
          pullRequest: {
            id: "pr-1",
            prNumber: 42,
            title: "Add payment webhook",
            status: "BLOCKED",
          },
          _count: { findings: 4 },
        },
      ];

      const scans = aggregateRecentScans(rows);
      expect(scans).toEqual([
        {
          id: "scan-1",
          pullRequestId: "pr-1",
          prNumber: 42,
          prTitle: "Add payment webhook",
          prStatus: "BLOCKED",
          headSha: "abc1234567890",
          policyDecision: "BLOCK",
          riskScore: 82,
          scanType: "PR",
          findingsCount: 4,
          durationMs: 5000,
          createdAt: "2026-11-10T10:00:05.000Z",
        },
      ]);
    });
  });

  describe("aggregateTriggeredPolicies", () => {
    it("ranks policies by trigger frequency across unique findings and tracks open vs fixed", () => {
      const now = new Date("2026-11-10T10:00:00Z");
      const templates: RawPolicyTemplateRecord[] = [
        {
          id: "pol-secrets",
          name: "Block Exposed Secrets",
          description: "Detect leaked secrets and API tokens",
          severity: "CRITICAL",
          isDefault: true,
        },
        {
          id: "pol-sqli",
          name: "Enforce Parameterized Queries",
          description: "Prevent SQL injection",
          severity: "HIGH",
          isDefault: true,
          rules: { conditions: ["sql injection"] },
        },
      ];

      const findings: RawDetailFindingRecord[] = [
        {
          id: "f-1",
          type: "SECRET",
          severity: "CRITICAL",
          fileLocation: "src/a.ts",
          explanation: "Exposed Stripe API secret",
          fingerprint: "fp-1",
          createdAt: now,
        },
        {
          id: "f-2",
          type: "SECRET",
          severity: "CRITICAL",
          fileLocation: "src/b.ts",
          explanation: "Exposed GitHub token",
          fingerprint: "fp-2",
          createdAt: now,
        },
        {
          id: "f-3",
          type: "VULNERABILITY",
          severity: "HIGH",
          fileLocation: "src/db.ts",
          explanation: "Potential sql injection in user query",
          fingerprint: "fp-3",
          createdAt: now,
        },
      ];

      const policies = aggregateTriggeredPolicies(
        findings,
        [{ fingerprint: "fp-2", status: "RESOLVED" }],
        templates,
      );

      expect(policies).toEqual([
        {
          id: "pol-secrets",
          name: "Block Exposed Secrets",
          severity: "CRITICAL",
          triggerCount: 2,
          openCount: 1,
          fixedCount: 1,
        },
        {
          id: "pol-sqli",
          name: "Enforce Parameterized Queries",
          severity: "HIGH",
          triggerCount: 1,
          openCount: 1,
          fixedCount: 0,
        },
      ]);
    });
  });

  describe("fetchRepositoryOverview", () => {
    it("returns null and runs no child queries when the user does not own the repository", async () => {
      vi.mocked(prisma.repository.findFirst).mockResolvedValueOnce(null);

      const res = await fetchRepositoryOverview("user-intruder", "repo-secret");

      expect(res).toBeNull();
      expect(prisma.repository.findFirst).toHaveBeenCalledWith({
        where: { id: "repo-secret", userId: "user-intruder", isActive: true },
        select: { id: true },
      });
      expect(prisma.scanResult.findMany).not.toHaveBeenCalled();
      expect(prisma.finding.findMany).not.toHaveBeenCalled();
      expect(prisma.findingTriage.findMany).not.toHaveBeenCalled();
    });

    it("handles empty repositories without scans cleanly", async () => {
      const createdAt = new Date("2026-11-01T00:00:00Z");
      vi.mocked(prisma.repository.findFirst).mockResolvedValueOnce({ id: "repo-empty" } as never);
      vi.mocked(prisma.repository.findMany).mockResolvedValueOnce([
        { id: "repo-empty", fullName: "acme/empty-repo", owner: "acme", createdAt },
      ] as never);
      vi.mocked(prisma.findingTriage.findMany).mockResolvedValue([]);
      vi.mocked(prisma.pullRequest.findMany).mockResolvedValueOnce([]);
      vi.mocked(prisma.scanResult.findMany).mockResolvedValue([]);
      vi.mocked(prisma.scanResult.count).mockResolvedValueOnce(0);
      vi.mocked(prisma.finding.findMany).mockResolvedValue([]);
      vi.mocked(prisma.policyTemplate.findMany).mockResolvedValueOnce([]);

      const res = await fetchRepositoryOverview("user-1", "repo-empty");

      expect(res).not.toBeNull();
      expect(res?.repository.hasScans).toBe(false);
      expect(res?.totalScans).toBe(0);
      expect(res?.recentScans).toEqual([]);
      expect(res?.triggeredPolicies).toEqual([]);
      expect(res?.openVsFixed).toEqual({
        open: 0,
        fixed: 0,
        dismissed: 0,
        total: 0,
        fixRate: 0,
      });
    });

    it("scopes all queries to userId and aggregates scans, severity, policies, and open/fixed counts", async () => {
      const now = new Date("2026-11-15T12:00:00Z");
      vi.mocked(prisma.repository.findFirst).mockResolvedValueOnce({ id: "repo-1" } as never);
      vi.mocked(prisma.repository.findMany).mockResolvedValueOnce([
        { id: "repo-1", fullName: "acme/api", owner: "acme", createdAt: now },
      ] as never);
      vi.mocked(prisma.pullRequest.findMany).mockResolvedValueOnce([]);

      vi.mocked(prisma.scanResult.findMany).mockImplementation((async (args?: {
        take?: number;
      }) => {
        if (typeof args?.take === "number") {
          return [
            {
              id: "scan-10",
              headSha: "deadbeef123",
              riskScore: 65,
              policyDecision: "BLOCK",
              scanType: "PR",
              startedAt: null,
              completedAt: null,
              durationMs: 2400,
              createdAt: now,
              pullRequest: {
                id: "pr-9",
                prNumber: 9,
                title: "Update auth middleware",
                status: "BLOCKED",
              },
              _count: { findings: 2 },
            },
          ];
        }
        return [{ id: "scan-10", createdAt: now, pullRequest: { repositoryId: "repo-1" } }];
      }) as never);
      vi.mocked(prisma.scanResult.count).mockResolvedValueOnce(3);

      const findingRows = [
        {
          id: "f-open",
          type: "SECRET",
          severity: "CRITICAL",
          fileLocation: "src/env.ts",
          explanation: "Hardcoded secret key",
          cwe: null,
          complianceTags: [],
          fingerprint: "fp-open",
          createdAt: now,
          scanResult: { pullRequest: { repositoryId: "repo-1" } },
        },
        {
          id: "f-fixed",
          type: "VULNERABILITY",
          severity: "INFO",
          fileLocation: "src/headers.ts",
          explanation: "Missing CSP header",
          cwe: null,
          complianceTags: [],
          fingerprint: "fp-fixed",
          createdAt: now,
          scanResult: { pullRequest: { repositoryId: "repo-1" } },
        },
      ];
      vi.mocked(prisma.finding.findMany).mockResolvedValue(findingRows as never);

      vi.mocked(prisma.findingTriage.findMany).mockResolvedValue([
        {
          repositoryId: "repo-1",
          fingerprint: "fp-fixed",
          status: "RESOLVED",
          createdAt: new Date(now.getTime() - 3600_000),
          resolvedAt: now,
          updatedAt: now,
        },
      ] as never);

      vi.mocked(prisma.policyTemplate.findMany).mockResolvedValueOnce([
        {
          id: "pol-1",
          name: "Block Exposed Secrets",
          description: "Detect leaked secret tokens",
          severity: "CRITICAL",
          isDefault: true,
        },
      ] as never);

      const res = await fetchRepositoryOverview("user-1", "repo-1");

      expect(res).not.toBeNull();
      expect(res?.totalScans).toBe(3);
      expect(res?.recentScans).toHaveLength(1);
      expect(res?.recentScans[0]?.prNumber).toBe(9);
      expect(res?.openVsFixed).toEqual({
        open: 1,
        fixed: 1,
        dismissed: 0,
        total: 2,
        fixRate: 50,
      });
      expect(res?.repository.openFindings.critical).toBe(1);
      expect(res?.triggeredPolicies[0]).toMatchObject({
        id: "pol-1",
        name: "Block Exposed Secrets",
        triggerCount: 1,
        openCount: 1,
        fixedCount: 0,
      });

      // Verify child queries enforce repository.userId ownership filter
      expect(prisma.scanResult.count).toHaveBeenCalledWith({
        where: { pullRequest: { repositoryId: "repo-1", repository: { userId: "user-1" } } },
      });
    });
  });
});
