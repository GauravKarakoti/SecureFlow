/**
 * @vitest-environment jsdom
 */
import "@testing-library/jest-dom/vitest";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor, act } from "@testing-library/react";
import React from "react";
import DashboardClient from "./dashboard-client";
import * as syncAction from "@/lib/actions/sync-repositories";
import { resetScanStatusStreamForTesting } from "@/hooks/use-scan-status-stream";

// Mock react-countup
vi.mock("react-countup", () => ({
  default: ({ end }: { end: number }) => <span data-testid="countup-value">{end}</span>,
}));

// Mock recharts
vi.mock("recharts", () => ({
  ResponsiveContainer: ({ children }: { children: React.ReactNode }) => (
    <div data-testid="responsive-container">{children}</div>
  ),
  AreaChart: ({ data, children }: { data: unknown[]; children: React.ReactNode }) => (
    <svg data-testid="area-chart" data-count={data?.length}>
      {children}
    </svg>
  ),
  Area: () => <g data-testid="area-series" />,
  BarChart: ({ data, children }: { data: unknown[]; children: React.ReactNode }) => (
    <svg data-testid="severity-bar-chart" data-count={data?.length}>
      {children}
    </svg>
  ),
  Bar: ({ dataKey }: { dataKey: string }) => <g data-testid={`bar-${dataKey}`} />,
  CartesianGrid: () => <g data-testid="cartesian-grid" />,
  XAxis: () => <g data-testid="x-axis" />,
  YAxis: () => <g data-testid="y-axis" />,
  Tooltip: () => <div data-testid="chart-tooltip" />,
  Legend: () => <div data-testid="chart-legend" />,
}));

const mockPush = vi.fn();

vi.mock("next/navigation", () => ({
  useRouter: () => ({
    push: mockPush,
    replace: vi.fn(),
    refresh: vi.fn(),
    prefetch: vi.fn(),
  }),
}));

// Mock next/link
vi.mock("next/link", () => ({
  default: ({
    href,
    children,
    ...props
  }: {
    href: string;
    children: React.ReactNode;
    [key: string]: unknown;
  }) => (
    <a href={href} {...props}>
      {children}
    </a>
  ),
}));

describe("DashboardClient component (#1446)", () => {
  const defaultProps = {
    stats: {
      totalScans: 48,
      blockedPRs: 5,
      approvedPRs: 40,
      secretsDetected: 3,
    },
    prs: [
      {
        id: "pr-1",
        prNumber: 101,
        title: "feat(auth): add OAuth2 provider support",
        status: "PASS",
        createdAt: "2026-10-20T10:00:00.000Z",
        repository: {
          fullName: "acme-corp/api-gateway",
        },
      },
      {
        id: "pr-2",
        prNumber: 102,
        title: "fix(jwt): resolve potential algorithm confusion vulnerability",
        status: "BLOCKED",
        createdAt: "2026-10-21T12:00:00.000Z",
        repository: {
          fullName: "acme-corp/auth-service",
        },
      },
      {
        id: "pr-3",
        prNumber: 103,
        title: "chore: bump dependencies",
        status: "PENDING",
        createdAt: "2026-10-22T08:30:00.000Z",
        repository: {
          fullName: "acme-corp/frontend",
        },
      },
    ],
    chartData: [
      { date: "2026-10-01", scans: 10 },
      { date: "2026-10-02", scans: 15 },
    ],
    distribution: {
      critical: 2,
      high: 4,
      medium: 8,
      low: 12,
    },
    repoCount: 5,
    needsGitHubAppInstall: false,
    githubAppUrl: "https://github.com/apps/secureflow-scanner",
  };

  beforeEach(() => {
    vi.clearAllMocks();
  });

  describe("Header and Stats Hydration", () => {
    it("renders page title, subtitle, and monitoring badge", () => {
      render(<DashboardClient {...defaultProps} />);

      expect(screen.getByText("Risk Overview")).toBeInTheDocument();
      expect(
        screen.getByText(
          "Monitor repository security, scan activity, and pull request health from one place.",
        ),
      ).toBeInTheDocument();
      expect(screen.getByText("SecureFlow monitoring active")).toBeInTheDocument();
      expect(screen.getByText("• 5 Protected Repositories")).toBeInTheDocument();
    });

    it("omits protected repositories counter when repoCount is zero", () => {
      render(<DashboardClient {...defaultProps} repoCount={0} />);

      expect(screen.queryByText(/Protected Repositories/)).not.toBeInTheDocument();
    });

    it("renders all four stat cards with correct metrics", () => {
      render(<DashboardClient {...defaultProps} />);

      expect(screen.getByText("Total Scans")).toBeInTheDocument();
      expect(screen.getByText("Blocked PRs")).toBeInTheDocument();
      expect(screen.getByText("Approved PRs")).toBeInTheDocument();
      expect(screen.getByText("Secrets Detected")).toBeInTheDocument();

      const values = screen.getAllByTestId("countup-value").map((el) => el.textContent);
      expect(values).toEqual(["48", "5", "40", "3"]);
    });

    it("renders themed Heist Risk Score and Vault Integrity Status metrics (#1711)", () => {
      render(<DashboardClient {...defaultProps} />);

      expect(screen.getByText(/Heist Risk Score/i)).toBeInTheDocument();
      expect(screen.getByText(/Vault Integrity Status/i)).toBeInTheDocument();
      expect(screen.getByText(/Shareable Report/i)).toBeInTheDocument();
    });
  });

  describe("GitHub App Onboarding Prompt", () => {
    it("renders onboarding banner when needsGitHubAppInstall is true", () => {
      render(
        <DashboardClient
          {...defaultProps}
          needsGitHubAppInstall={true}
          githubAppUrl="https://github.com/apps/my-app"
        />,
      );

      expect(screen.getByText("Install SecureFlow GitHub Application")).toBeInTheDocument();
      expect(screen.getByText(/Action Required \/\/ Connect Repositories/i)).toBeInTheDocument();

      const link = screen.getByRole("link", { name: /Install GitHub App/i });
      expect(link).toHaveAttribute("href", "https://github.com/apps/my-app");
    });

    it("does not render onboarding banner when needsGitHubAppInstall is false", () => {
      render(<DashboardClient {...defaultProps} needsGitHubAppInstall={false} />);

      expect(screen.queryByText("Install SecureFlow GitHub Application")).not.toBeInTheDocument();
    });
  });

  describe("Scan Activity Chart", () => {
    it("renders chart when scan activity data is provided", () => {
      render(<DashboardClient {...defaultProps} />);

      expect(screen.getByText("Scan Activity")).toBeInTheDocument();
      expect(screen.getByText("Last 30 Days")).toBeInTheDocument();
      expect(screen.getByTestId("area-chart")).toHaveAttribute("data-count", "2");
    });

    it("renders empty state placeholder when chartData is empty", () => {
      render(<DashboardClient {...defaultProps} chartData={[]} />);

      expect(screen.getByText("No Scan Activity")).toBeInTheDocument();
      expect(
        screen.getByText(
          "Run your first repository scan to start visualizing scan activity over time.",
        ),
      ).toBeInTheDocument();
    });
  });

  describe("Severity Distribution", () => {
    it("renders distribution rows with severity counts and percentage bars", () => {
      render(<DashboardClient {...defaultProps} />);

      expect(screen.getByText("Severity Distribution")).toBeInTheDocument();
      expect(screen.getByText("Critical")).toBeInTheDocument();
      expect(screen.getByText("High")).toBeInTheDocument();
      expect(screen.getByText("Medium")).toBeInTheDocument();
      expect(screen.getByText("Low")).toBeInTheDocument();

      expect(screen.getByText("2")).toBeInTheDocument();
      expect(screen.getByText("4")).toBeInTheDocument();
      expect(screen.getByText("8")).toBeInTheDocument();
      expect(screen.getByText("12")).toBeInTheDocument();
    });

    it("renders empty state placeholder when all severity counts are zero", () => {
      render(
        <DashboardClient
          {...defaultProps}
          distribution={{ critical: 0, high: 0, medium: 0, low: 0 }}
        />,
      );

      expect(screen.getByText("No Security Findings")).toBeInTheDocument();
      expect(
        screen.getByText("Severity metrics will appear after your first successful scan."),
      ).toBeInTheDocument();
    });
  });

  describe("Recent Pull Requests Table", () => {
    it("renders list of pull requests with titles, repo names, and statuses", () => {
      render(<DashboardClient {...defaultProps} />);

      expect(screen.getByText("Recent Pull Requests")).toBeInTheDocument();
      expect(screen.getByText("feat(auth): add OAuth2 provider support")).toBeInTheDocument();
      expect(
        screen.getByText("fix(jwt): resolve potential algorithm confusion vulnerability"),
      ).toBeInTheDocument();
      expect(screen.getByText("chore: bump dependencies")).toBeInTheDocument();

      expect(screen.getByText("#101")).toBeInTheDocument();
      expect(screen.getByText("#102")).toBeInTheDocument();
      expect(screen.getByText("#103")).toBeInTheDocument();

      expect(screen.getByText("acme-corp/api-gateway")).toBeInTheDocument();
      expect(screen.getByText("acme-corp/auth-service")).toBeInTheDocument();
      expect(screen.getByText("acme-corp/frontend")).toBeInTheDocument();

      expect(screen.getByText("PASS")).toBeInTheDocument();
      expect(screen.getByText("BLOCKED")).toBeInTheDocument();
      expect(screen.getByText("PENDING")).toBeInTheDocument();
    });

    it("renders empty state placeholder when prs list is empty", () => {
      render(<DashboardClient {...defaultProps} prs={[]} />);

      expect(screen.getByText("No Pull Requests Yet")).toBeInTheDocument();
      expect(
        screen.getByText(
          "Connect a repository and run a scan to view pull requests, security findings, and policy results here.",
        ),
      ).toBeInTheDocument();
    });
  });

  describe("Repository Sync Action", () => {
    it("handles successful repository sync with skipped and failed notes", async () => {
      vi.spyOn(syncAction, "triggerRepositorySync").mockResolvedValue({
        synced: 3,
        skipped: 2,
        skippedRepositories: ["repo-a", "repo-b"],
        failed: 1,
        hasInstallation: true,
      });

      render(<DashboardClient {...defaultProps} />);

      fireEvent.click(screen.getByText("Sync Repositories"));

      await waitFor(() => {
        expect(
          screen.getByText(
            "Successfully synchronized 3 repositories. 2 already tracked by another user (repo-a, repo-b). 1 could not be saved.",
          ),
        ).toBeInTheDocument();
      });
    });

    it("handles response when GitHub App installation is missing", async () => {
      vi.spyOn(syncAction, "triggerRepositorySync").mockResolvedValue({
        synced: 0,
        hasInstallation: false,
      });

      render(<DashboardClient {...defaultProps} />);

      fireEvent.click(screen.getByText("Sync Repositories"));

      await waitFor(() => {
        expect(
          screen.getByText(
            "No GitHub App installation found. Please install the GitHub App first.",
          ),
        ).toBeInTheDocument();
      });
    });

    it("handles response when repositories are already up to date", async () => {
      vi.spyOn(syncAction, "triggerRepositorySync").mockResolvedValue({
        synced: 0,
        hasInstallation: true,
      });

      render(<DashboardClient {...defaultProps} />);

      fireEvent.click(screen.getByText("Sync Repositories"));

      await waitFor(() => {
        expect(screen.getByText("Repositories are up to date.")).toBeInTheDocument();
      });
    });

    it("handles sync action errors gracefully", async () => {
      vi.spyOn(syncAction, "triggerRepositorySync").mockRejectedValue(
        new Error("Network connection failure"),
      );

      render(<DashboardClient {...defaultProps} />);

      fireEvent.click(screen.getByText("Sync Repositories"));

      await waitFor(() => {
        expect(
          screen.getByText("Sync failed. Please check GitHub App permissions."),
        ).toBeInTheDocument();
      });
    });
  });

  describe("Onboarding Checklist Integration (#1787)", () => {
    it("renders OnboardingChecklist when onboardingStatus is supplied", () => {
      render(
        <DashboardClient
          {...defaultProps}
          onboardingStatus={{
            appInstalled: true,
            repoConnected: true,
            webhookReceived: false,
            policyEnabled: true,
            firstScanCompleted: false,
            allComplete: false,
          }}
        />,
      );

      expect(screen.getByTestId("onboarding-checklist")).toBeInTheDocument();
      expect(screen.getByText("Get Started with SecureFlow")).toBeInTheDocument();
      expect(screen.getByText("3 of 5 Complete")).toBeInTheDocument();
    });
  });

  describe("Live Scan Status SSE (#2554)", () => {
    it("updates PR status in place from SSE events and shows manual refresh on fallback", () => {
      vi.useFakeTimers();
      const instances: Array<{
        url: string;
        onopen: ((ev: Event) => void) | null;
        onmessage: ((ev: MessageEvent) => void) | null;
        onerror: ((ev: Event) => void) | null;
        close: () => void;
      }> = [];

      class TestEventSource {
        url: string;
        onopen: ((ev: Event) => void) | null = null;
        onmessage: ((ev: MessageEvent) => void) | null = null;
        onerror: ((ev: Event) => void) | null = null;
        close = vi.fn();
        constructor(url: string) {
          this.url = url;
          instances.push(this);
        }
      }

      (globalThis as any).EventSource = TestEventSource;
      resetScanStatusStreamForTesting();

      try {
        render(<DashboardClient {...defaultProps} />);
        expect(instances).toHaveLength(1);
        expect(screen.getByText("PASS")).toBeInTheDocument();

        act(() => {
          instances[0].onopen?.(new Event("open"));
          instances[0].onmessage?.(
            new MessageEvent("message", {
              data: JSON.stringify({
                type: "scan_status",
                event: {
                  eventId: "sse-1",
                  type: "STARTED",
                  repositoryId: "repo-1",
                  repositoryFullName: "acme/app",
                  prNumber: 42,
                  pullRequestId: "pr-1",
                  status: "SCANNING",
                  timestamp: new Date().toISOString(),
                },
              }),
            }),
          );
        });

        expect(screen.getByText("Live")).toBeInTheDocument();
        expect(screen.getByText("SCANNING")).toBeInTheDocument();

        // Exhaust reconnects to enter manual_fallback
        for (let i = 0; i < 6; i++) {
          const current = instances[instances.length - 1];
          act(() => {
            current.onerror?.(new Event("error"));
          });
          if (i < 5) {
            act(() => {
              vi.advanceTimersByTime(30_000);
            });
          }
        }

        expect(screen.getByTestId("scan-stream-manual-refresh")).toBeInTheDocument();
      } finally {
        resetScanStatusStreamForTesting();
        vi.useRealTimers();
        delete (globalThis as any).EventSource;
      }
    });
  });

  describe("Findings Trend by Severity (#2503)", () => {
    it("renders stacked severity trend chart with repository filter when data is supplied", () => {
      render(
        <DashboardClient
          {...defaultProps}
          repositories={[{ id: "repo-1", fullName: "acme-corp/api-gateway" }]}
          severityTrend={[{ date: "Sep 19", critical: 1, high: 2, medium: 0, low: 1 }]}
        />,
      );

      expect(screen.getByText("Findings Trend by Severity")).toBeInTheDocument();
      expect(screen.getByLabelText("Filter findings trend by repository")).toBeInTheDocument();
      expect(screen.getByTestId("severity-bar-chart")).toHaveAttribute("data-count", "1");
    });

    it("renders empty state when severityTrend has no findings", () => {
      render(<DashboardClient {...defaultProps} severityTrend={[]} />);

      expect(screen.getByText("No Findings Trend Data")).toBeInTheDocument();
    });
  });

  describe("Merged with Open Critical Findings Filter & Report (#2605)", () => {
    it("toggles dashboard filter to list PRs merged with open CRITICAL findings and commit SHA", () => {
      render(
        <DashboardClient
          {...defaultProps}
          mergedCriticalReports={[
            {
              id: "audit-crit-1",
              pullRequestId: "pr-2",
              prNumber: 102,
              prTitle: "fix(jwt): resolve potential algorithm confusion vulnerability",
              repositoryFullName: "acme-corp/auth-service",
              commitSha: "deadbeef12345678",
              criticalCount: 2,
              mergedAt: "2026-12-08T04:00:00.000Z",
            },
          ]}
        />,
      );

      fireEvent.click(screen.getByTestId("dashboard-pr-filter-merged-critical"));

      expect(screen.getByTestId("merged-critical-report-list")).toBeInTheDocument();
      expect(screen.getByText("2 CRITICAL open")).toBeInTheDocument();
      expect(screen.getByText("commit deadbee")).toBeInTheDocument();
      expect(screen.getByText("View in Vault Logs →")).toHaveAttribute(
        "href",
        "/dashboard/audit?mergedCritical=1",
      );
    });
  });

  describe("Repository Group Filter (#3005)", () => {
    const sampleGroups = [
      {
        id: "grp-payments",
        name: "Payments Team",
        description: "Checkout and ledger services",
        color: "#6366f1",
        repositoryCount: 2,
        openFindings: 7,
        severityCounts: {
          critical: 2,
          high: 3,
          medium: 1,
          low: 1,
          info: 0,
        },
        blockedPRs: 1,
        approvedPRs: 4,
        currentPeriodFindings: 5,
        previousPeriodFindings: 4,
        trendDelta: 1,
        trendPercent: 25,
        trendDirection: "up" as const,
        repositoryIds: ["repo-1", "repo-2"],
        members: [
          {
            repositoryId: "repo-1",
            fullName: "acme/checkout",
            openFindings: 4,
            severityCounts: { critical: 1, high: 2, medium: 1, low: 0, info: 0 },
            blockedPRs: 1,
            approvedPRs: 2,
            currentPeriodFindings: 3,
            previousPeriodFindings: 2,
          },
          {
            repositoryId: "repo-2",
            fullName: "acme/ledger",
            openFindings: 3,
            severityCounts: { critical: 1, high: 1, medium: 0, low: 1, info: 0 },
            blockedPRs: 0,
            approvedPRs: 2,
            currentPeriodFindings: 2,
            previousPeriodFindings: 2,
          },
        ],
        createdAt: "2026-12-01T00:00:00.000Z",
        updatedAt: "2026-12-10T00:00:00.000Z",
      },
    ];

    it("renders the repository group selector and navigates when a group is chosen", () => {
      render(<DashboardClient {...defaultProps} groups={sampleGroups} />);

      const select = screen.getByTestId("dashboard-group-select");
      expect(select).toBeInTheDocument();
      fireEvent.change(select, { target: { value: "grp-payments" } });

      expect(mockPush).toHaveBeenCalledWith("/dashboard?group=grp-payments");
    });

    it("renders active group totals, 30d trend badge, and findings link when selected", () => {
      render(
        <DashboardClient {...defaultProps} groups={sampleGroups} selectedGroupId="grp-payments" />,
      );

      expect(screen.getByTestId("dashboard-group-open-badge")).toHaveTextContent("7 open findings");
      expect(screen.getByTestId("dashboard-group-trend-badge")).toHaveTextContent(
        "30d trend: +1 (+25%)",
      );
      expect(screen.getByTestId("dashboard-group-findings-link")).toHaveAttribute(
        "href",
        "/dashboard/findings?group=grp-payments",
      );

      fireEvent.click(screen.getByTestId("dashboard-group-clear"));
      expect(mockPush).toHaveBeenCalledWith("/dashboard");
    });
  });

  describe("Monthly LLM Token Budget Display & Warnings (#3203)", () => {
    it("displays consumption bar and 80% warning alert with Vault Logs link", () => {
      render(
        <DashboardClient
          {...defaultProps}
          tokenBudgetStatus={{
            installationId: "default",
            monthKey: "2026-12",
            resetsAt: "2027-01-01T00:00:00.000Z",
            budget: 100_000,
            usedTokens: 82_000,
            remainingTokens: 18_000,
            percentUsed: 82,
            warningThresholdReached: true,
            warningThresholdPercent: 80,
            exhausted: false,
            exhaustedAction: "DETERMINISTIC_ONLY",
            alert80SentThisMonth: true,
            alert100SentThisMonth: false,
          }}
        />,
      );

      expect(screen.getByTestId("dashboard-token-budget-usage")).toHaveTextContent(
        "82,000 / 100,000 tokens",
      );
      expect(screen.getByTestId("dashboard-token-budget-badge")).toHaveTextContent("Warning (82%)");
      expect(screen.getByTestId("dashboard-token-budget-warning")).toHaveTextContent(
        "82% (80% alert threshold)",
      );
    });

    it("displays 100% exhaustion alert stating deterministic-only mode", () => {
      render(
        <DashboardClient
          {...defaultProps}
          tokenBudgetStatus={{
            installationId: "default",
            monthKey: "2026-12",
            resetsAt: "2027-01-01T00:00:00.000Z",
            budget: 100_000,
            usedTokens: 100_000,
            remainingTokens: 0,
            percentUsed: 100,
            warningThresholdReached: true,
            warningThresholdPercent: 80,
            exhausted: true,
            exhaustedAction: "DETERMINISTIC_ONLY",
            alert80SentThisMonth: true,
            alert100SentThisMonth: true,
          }}
        />,
      );

      expect(screen.getByTestId("dashboard-token-budget-badge")).toHaveTextContent(
        "Exhausted (100%)",
      );
      expect(screen.getByTestId("dashboard-token-budget-exhausted")).toHaveTextContent(
        "deterministic rules only (AI analysis skipped)",
      );
    });
  });
});
