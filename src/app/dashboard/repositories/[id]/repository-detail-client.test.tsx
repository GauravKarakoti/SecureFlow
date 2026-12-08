/**
 * @vitest-environment jsdom
 */

import { describe, it, expect } from "vitest";
import { render, screen } from "@testing-library/react";
import RepositoryDetailClient from "./repository-detail-client";
import type { RepositoryDetailData } from "@/lib/repositories/types";

function makeBaseOverview(overrides?: Partial<RepositoryDetailData>): RepositoryDetailData {
  return {
    totalScans: 5,
    repository: {
      id: "repo-alpha",
      fullName: "acme/alpha-service",
      owner: "acme",
      hasScans: true,
      lastScanAt: "2026-11-19T10:00:00Z",
      openFindings: {
        critical: 1,
        high: 2,
        medium: 1,
        low: 1,
        info: 1,
        total: 6,
      },
      blockedPrsLast30Days: 1,
      medianResolveTimeMs: 3600000,
      medianResolveTimeFormatted: "1.0h",
      healthScore: 76,
      healthTier: "GOOD",
      securityGrade: "B",
      gradeBreakdown: {
        grade: "B",
        score: 76,
        label: "Low Risk",
        baseScore: 100,
        totalDeductions: 24,
        openFindingCount: 6,
        bySeverity: {
          critical: { count: 1, penalty: 25 },
          high: { count: 2, penalty: 20 },
          medium: { count: 1, penalty: 4 },
          low: { count: 1, penalty: 1 },
          info: { count: 1, penalty: 0 },
        },
        byAge: {
          under7d: 6,
          days7To29: 0,
          days30To89: 0,
          days90Plus: 0,
        },
      },
      trend: [
        { week: 1, weekLabel: "W1", score: 70 },
        { week: 8, weekLabel: "W8", score: 76 },
      ],
    },
    openVsFixed: {
      open: 6,
      fixed: 4,
      dismissed: 1,
      total: 11,
      fixRate: 40,
    },
    recentScans: [
      {
        id: "scan-1",
        pullRequestId: "pr-12",
        prNumber: 12,
        prTitle: "Refactor token validation",
        prStatus: "BLOCKED",
        headSha: "1a2b3c4d5e6f",
        policyDecision: "BLOCK",
        riskScore: 78,
        scanType: "PR",
        findingsCount: 3,
        durationMs: 2400,
        createdAt: "2026-11-19T10:00:00Z",
      },
    ],
    triggeredPolicies: [
      {
        id: "pol-secrets",
        name: "Block Exposed Secrets",
        severity: "CRITICAL",
        triggerCount: 4,
        openCount: 3,
        fixedCount: 1,
      },
    ],
    ...overrides,
  };
}

describe("RepositoryDetailClient (#2601)", () => {
  it("renders recent scans, severity breakdown, most triggered policies, and open vs fixed counts", () => {
    render(<RepositoryDetailClient overview={makeBaseOverview()} />);

    expect(screen.getByText("acme/alpha-service")).toBeDefined();
    expect(screen.getByTestId("open-count-value").textContent).toBe("6");
    expect(screen.getByTestId("fixed-count-value").textContent).toBe("4");
    expect(screen.getByText(/40% fixed/)).toBeDefined();

    // Findings by severity includes all 5 severity levels
    const severityCard = screen.getByTestId("findings-by-severity-card");
    for (const label of ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]) {
      expect(severityCard.textContent).toContain(label);
    }

    // Recent scans table shows PR, SHA, decision, and links
    const scansCard = screen.getByTestId("recent-scans-card");
    expect(scansCard.textContent).toContain("#12 · Refactor token validation");
    expect(scansCard.textContent).toContain("1a2b3c4");
    expect(scansCard.textContent).toContain("BLOCK");

    const links = screen.getAllByRole("link");
    expect(links.some((l) => l.getAttribute("href") === "/dashboard/repositories")).toBe(true);
    expect(links.some((l) => l.getAttribute("href") === "/dashboard/scans/scan-1")).toBe(true);
    expect(
      links.some(
        (l) => l.getAttribute("href") === "/dashboard/findings?repo=repo-alpha&severity=CRITICAL",
      ),
    ).toBe(true);

    // Most triggered policies
    const policiesCard = screen.getByTestId("most-triggered-policies-card");
    expect(policiesCard.textContent).toContain("Block Exposed Secrets");
    expect(policiesCard.textContent).toContain("4 triggers");
    expect(policiesCard.textContent).toContain("3 open · 1 fixed");
  });

  it("renders clean empty states for repositories without scans", () => {
    const emptyOverview = makeBaseOverview({
      totalScans: 0,
      recentScans: [],
      triggeredPolicies: [],
      openVsFixed: { open: 0, fixed: 0, dismissed: 0, total: 0, fixRate: 0 },
      repository: {
        ...makeBaseOverview().repository,
        hasScans: false,
        lastScanAt: null,
        openFindings: { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 },
        blockedPrsLast30Days: 0,
        medianResolveTimeMs: null,
        medianResolveTimeFormatted: "—",
        healthScore: null,
        healthTier: "UNRANKED",
        securityGrade: "N/A",
        gradeBreakdown: {
          grade: "N/A",
          score: null,
          label: "Never Scanned",
          baseScore: 100,
          totalDeductions: 0,
          openFindingCount: 0,
          bySeverity: {
            critical: { count: 0, penalty: 0 },
            high: { count: 0, penalty: 0 },
            medium: { count: 0, penalty: 0 },
            low: { count: 0, penalty: 0 },
            info: { count: 0, penalty: 0 },
          },
          byAge: { under7d: 0, days7To29: 0, days30To89: 0, days90Plus: 0 },
        },
        trend: [],
      },
    });

    render(<RepositoryDetailClient overview={emptyOverview} />);

    expect(screen.getByTestId("open-vs-fixed-empty")).toBeDefined();
    expect(screen.getByTestId("severity-empty")).toBeDefined();
    expect(screen.getByTestId("recent-scans-empty")).toBeDefined();
    expect(screen.getByTestId("policies-empty")).toBeDefined();
  });
});
