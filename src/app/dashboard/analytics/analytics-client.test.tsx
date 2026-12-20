/**
 * @vitest-environment jsdom
 */
import { describe, it, expect } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";
import AnalyticsClient from "./analytics-client";

const mockProps = {
  dailyMetrics: [
    { date: "Aug 1", scans: 3, findings: 5, criticalFindings: 1, avgRiskScore: 45.2 },
    { date: "Aug 2", scans: 2, findings: 3, criticalFindings: 0, avgRiskScore: 22.0 },
    { date: "Aug 3", scans: 5, findings: 8, criticalFindings: 2, avgRiskScore: 67.8 },
  ],
  severityTrend: [
    { date: "Aug 1", critical: 1, high: 2, medium: 1, low: 1 },
    { date: "Aug 2", critical: 0, high: 1, medium: 1, low: 1 },
    { date: "Aug 3", critical: 2, high: 3, medium: 2, low: 1 },
  ],
  repoSummaries: [
    {
      repositoryId: "repo-1",
      repositoryName: "acme/backend-api",
      totalScans: 15,
      totalFindings: 23,
      criticalFindings: 3,
      highFindings: 8,
      mediumFindings: 7,
      lowFindings: 5,
      averageRiskScore: 52.3,
      lastScanAt: "2026-08-30T10:00:00Z",
      passRate: 73,
    },
    {
      repositoryId: "repo-2",
      repositoryName: "acme/frontend",
      totalScans: 10,
      totalFindings: 5,
      criticalFindings: 0,
      highFindings: 1,
      mediumFindings: 2,
      lowFindings: 2,
      averageRiskScore: 18.5,
      lastScanAt: "2026-08-29T14:00:00Z",
      passRate: 90,
    },
  ],
  topFindingTypes: [
    { type: "SECRET", count: 15, percentage: 42.0 },
    { type: "VULNERABILITY", count: 12, percentage: 33.5 },
    { type: "MISCONFIG", count: 9, percentage: 24.5 },
  ],
  scanVelocity: [
    { period: "Aug 1", count: 3 },
    { period: "Aug 2", count: 2 },
    { period: "Aug 3", count: 5 },
  ],
  summary: {
    totalScans: 156,
    totalFindings: 89,
    totalPRs: 42,
    overallPassRate: 78,
    avgRiskScore: 34.5,
    trendDirection: "down" as const,
    overdueFindings: 0,
    avgResolutionTime: "4.2h",
    resolvedFindings: 12,
  },
};

describe("AnalyticsClient", () => {
  it("renders the page title", () => {
    render(<AnalyticsClient {...mockProps} />);
    expect(screen.getByText("Analytics & Trends")).toBeTruthy();
  });

  it("renders the subtitle", () => {
    render(<AnalyticsClient {...mockProps} />);
    expect(screen.getByText(/Deep dive into scan history/)).toBeTruthy();
  });

  it("renders all summary stat cards including resolution time", () => {
    render(<AnalyticsClient {...mockProps} />);
    // Used getAllByText because these labels also appear as table headers
    expect(screen.getAllByText("Total Scans")[0]).toBeTruthy();
    expect(screen.getAllByText("Total Findings")[0]).toBeTruthy();
    expect(screen.getAllByText("Pass Rate")[0]).toBeTruthy();
    expect(screen.getAllByText("Avg Risk Score")[0]).toBeTruthy();
    expect(screen.getAllByText("Avg Resolution")[0]).toBeTruthy();
    expect(screen.getByText("4.2h")).toBeTruthy();
  });

  it("renders themed Heist Risk Score, Vault Integrity Status, and Shareable Report button (#1711)", () => {
    render(<AnalyticsClient {...mockProps} />);
    expect(screen.getByText("Heist Risk Score")).toBeTruthy();
    expect(screen.getByText("Vault Integrity Status")).toBeTruthy();
    expect(screen.getByText("Shareable Report")).toBeTruthy();
  });

  it("renders chart section headers", () => {
    render(<AnalyticsClient {...mockProps} />);
    expect(screen.getByText("Scan Activity & Findings")).toBeTruthy();
    expect(screen.getByText("Severity Trend Over Time")).toBeTruthy();
    expect(screen.getByText("Top Finding Types")).toBeTruthy();
    expect(screen.getByText("Repository Comparison")).toBeTruthy();
  });

  it("renders repository names in the comparison table", () => {
    render(<AnalyticsClient {...mockProps} />);
    expect(screen.getByText("acme/backend-api")).toBeTruthy();
    expect(screen.getByText("acme/frontend")).toBeTruthy();
  });

  it("renders finding type labels", () => {
    render(<AnalyticsClient {...mockProps} />);
    expect(screen.getByText("SECRET")).toBeTruthy();
    expect(screen.getByText("VULNERABILITY")).toBeTruthy();
    expect(screen.getByText("MISCONFIG")).toBeTruthy();
  });

  it("renders export buttons", () => {
    render(<AnalyticsClient {...mockProps} />);
    expect(screen.getByText("Export CSV")).toBeTruthy();
    expect(screen.getByText("Export JSON")).toBeTruthy();
  });

  it("shows trend direction", () => {
    render(<AnalyticsClient {...mockProps} />);
    expect(screen.getByText("Finding trends decreasing")).toBeTruthy();
  });

  it("renders empty state when no data", () => {
    const emptyProps = {
      ...mockProps,
      dailyMetrics: [],
      severityTrend: [],
      repoSummaries: [],
      topFindingTypes: [],
      scanVelocity: [],
    };
    render(<AnalyticsClient {...emptyProps} />);
    expect(screen.getByText("No Scan Data")).toBeTruthy();
    expect(screen.getByText("No Repositories")).toBeTruthy();
  });

  it("shows 'Show All' button when more than 5 repos", () => {
    const manyRepos = {
      ...mockProps,
      repoSummaries: Array.from({ length: 8 }, (_, i) => ({
        ...mockProps.repoSummaries[0],
        repositoryId: `repo-${i}`,
        repositoryName: `org/repo-${i}`,
      })),
    };
    render(<AnalyticsClient {...manyRepos} />);
    expect(screen.getByText(/Show All/)).toBeTruthy();
  });

  it("renders severity badges in table", () => {
    render(<AnalyticsClient {...mockProps} />);
    // The risk score badge should appear
    expect(screen.getByText("52.3")).toBeTruthy();
    expect(screen.getByText("18.5")).toBeTruthy();
    // Pass rate badges
    expect(screen.getByText("73%")).toBeTruthy();
    expect(screen.getByText("90%")).toBeTruthy();
  });

  it("offers a 7/30/90-day range selector and marks the active range", () => {
    render(<AnalyticsClient {...mockProps} rangeDays={90} />);

    const nav = screen.getByRole("navigation", { name: "Time range" });
    const links = Array.from(nav.querySelectorAll("a"));
    expect(links.map((a) => a.textContent)).toEqual(["7d", "30d", "90d"]);
    expect(links.map((a) => a.getAttribute("href"))).toEqual([
      "?range=7",
      "?range=30",
      "?range=90",
    ]);
    expect(links.map((a) => a.getAttribute("aria-current"))).toEqual([null, null, "page"]);
  });

  it("labels the activity chart with the selected window", () => {
    render(<AnalyticsClient {...mockProps} rangeDays={7} />);
    expect(screen.getByText("Last 7 Days")).toBeTruthy();
    expect(screen.queryByText("Last 30 Days")).toBeNull();
  });

  it("defaults to 30 days", () => {
    render(<AnalyticsClient {...mockProps} />);
    expect(screen.getByText("Last 30 Days")).toBeTruthy();
  });

  describe("Hotspots Tab (#2018)", () => {
    const mockHotspots = [
      {
        repositoryId: "repo-1",
        repositoryFullName: "acme/backend-api",
        totalOpenFindings: 12,
        hotspotsByDepth: {
          1: [
            {
              directory: "src",
              pathPrefix: "src/",
              openCount: 10,
              severityCounts: { CRITICAL: 2, HIGH: 5, MEDIUM: 3, LOW: 0, INFO: 0 },
              trend: { direction: "up" as const, change: 4, percentage: 67 },
            },
            {
              directory: "docs",
              pathPrefix: "docs/",
              openCount: 2,
              severityCounts: { CRITICAL: 0, HIGH: 0, MEDIUM: 1, LOW: 1, INFO: 0 },
              trend: { direction: "flat" as const, change: 0, percentage: 0 },
            },
          ],
          2: [
            {
              directory: "src/lib",
              pathPrefix: "src/lib/",
              openCount: 8,
              severityCounts: { CRITICAL: 2, HIGH: 4, MEDIUM: 2, LOW: 0, INFO: 0 },
              trend: { direction: "up" as const, change: 3, percentage: 60 },
            },
          ],
          3: [],
        },
      },
      {
        repositoryId: "repo-2",
        repositoryFullName: "acme/frontend",
        totalOpenFindings: 0,
        hotspotsByDepth: {
          1: [],
          2: [],
          3: [],
        },
      },
    ];

    it("renders Hotspots tab trigger and switches tab", () => {
      render(<AnalyticsClient {...mockProps} hotspots={mockHotspots} />);
      const tabTrigger = screen.getByTestId("hotspots-tab-trigger");
      expect(tabTrigger).toBeTruthy();

      fireEvent.click(tabTrigger);
      expect(screen.getByText("Directory Hotspots")).toBeTruthy();
      expect(screen.getByText("src")).toBeTruthy();
      expect(screen.getByText("CRIT: 2")).toBeTruthy();
      expect(screen.getByText("+4")).toBeTruthy();
    });

    it("links directory hotspot row to Findings table filtered by path and repo", () => {
      render(<AnalyticsClient {...mockProps} hotspots={mockHotspots} />);
      const tabTrigger = screen.getByTestId("hotspots-tab-trigger");
      fireEvent.click(tabTrigger);

      const srcLink = screen.getByText("src").closest("a");
      expect(srcLink).toBeTruthy();
      expect(srcLink?.getAttribute("href")).toBe("/dashboard/findings?repo=repo-1&path=src%2F");
    });

    it("switches directory depth on depth button click", () => {
      render(<AnalyticsClient {...mockProps} hotspots={mockHotspots} />);
      fireEvent.click(screen.getByTestId("hotspots-tab-trigger"));

      expect(screen.getByText("src")).toBeTruthy();

      const depth2Btn = screen.getByTestId("depth-btn-2");
      fireEvent.click(depth2Btn);

      expect(screen.getByText("src/lib")).toBeTruthy();
    });

    it("renders empty state for empty repositories", () => {
      render(<AnalyticsClient {...mockProps} hotspots={[mockHotspots[1]]} />);
      fireEvent.click(screen.getByTestId("hotspots-tab-trigger"));

      expect(screen.getByTestId("hotspots-empty-state")).toBeTruthy();
      expect(screen.getByText("No Hotspots Found")).toBeTruthy();
    });
  });

  describe("Aggregated Scan Duration & Token Usage (#2544)", () => {
    it("displays Unknown for missing scan duration and token usage metrics", () => {
      render(<AnalyticsClient {...mockProps} />);
      const telemetrySection = screen.getByTestId("aggregated-scan-telemetry");
      expect(telemetrySection.textContent).toContain("Avg Scan Duration");
      expect(telemetrySection.textContent).toContain("Total Tokens Used");
      expect(telemetrySection.textContent).toContain("Unknown");
    });

    it("displays formatted duration and token counts when telemetry is recorded", () => {
      const propsWithTelemetry = {
        ...mockProps,
        summary: {
          ...mockProps.summary,
          avgScanDurationMs: 1850,
          totalTokensUsed: 4200,
          totalPromptTokens: 3100,
          totalCompletionTokens: 1100,
        },
      };
      render(<AnalyticsClient {...propsWithTelemetry} />);
      const telemetrySection = screen.getByTestId("aggregated-scan-telemetry");
      expect(telemetrySection.textContent).toContain("1.85s");
      expect(telemetrySection.textContent).toContain("4,200");
      expect(telemetrySection.textContent).toContain("3,100");
      expect(telemetrySection.textContent).toContain("1,100");
    });
  });

  describe("Secret Inventory Tab (#3006)", () => {
    it("switches to Secret Inventory tab when clicked", () => {
      render(<AnalyticsClient {...mockProps} />);
      fireEvent.click(screen.getByTestId("secret-inventory-tab-trigger"));
      expect(screen.getByTestId("secret-inventory-section")).toBeTruthy();
    });
  });
});
