/**
 * @vitest-environment jsdom
 */
import "@testing-library/jest-dom/vitest";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen } from "@testing-library/react";

const { authMock, scanResultFindFirstMock, redirectMock, notFoundMock } = vi.hoisted(() => ({
  authMock: vi.fn(),
  scanResultFindFirstMock: vi.fn(),
  redirectMock: vi.fn((url: string) => {
    throw new Error(`NEXT_REDIRECT: ${url}`);
  }),
  notFoundMock: vi.fn(() => {
    throw new Error("NEXT_NOT_FOUND");
  }),
}));

vi.mock("@/auth", () => ({ auth: authMock }));
vi.mock("@/lib/prisma", () => ({
  default: {
    scanResult: { findFirst: scanResultFindFirstMock },
  },
}));
vi.mock("next/navigation", () => ({ redirect: redirectMock, notFound: notFoundMock }));

import ScanDetailPage from "./page";

describe("ScanDetailPage (/dashboard/scans/[id]) (#1923)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("redirects unauthenticated users to signin", async () => {
    authMock.mockResolvedValueOnce(null);

    await expect(ScanDetailPage({ params: Promise.resolve({ id: "scan-1" }) })).rejects.toThrow(
      "NEXT_REDIRECT: /api/auth/signin",
    );
  });

  it("triggers notFound when scan does not exist or user lacks access", async () => {
    authMock.mockResolvedValueOnce({ user: { id: "user-123" } });
    scanResultFindFirstMock.mockResolvedValueOnce(null);

    await expect(
      ScanDetailPage({ params: Promise.resolve({ id: "scan-missing" }) }),
    ).rejects.toThrow("NEXT_NOT_FOUND");

    expect(scanResultFindFirstMock).toHaveBeenCalledWith(
      expect.objectContaining({
        where: {
          id: "scan-missing",
          pullRequest: { repository: { userId: "user-123" } },
        },
      }),
    );
  });

  it("renders scan details and comparison view when scan is found", async () => {
    authMock.mockResolvedValueOnce({ user: { id: "user-123" } });
    scanResultFindFirstMock.mockResolvedValueOnce({
      id: "scan-2",
      headSha: "sha2222222",
      createdAt: new Date("2026-11-21T10:00:00Z"),
      riskScore: 10,
      policyDecision: "PASS",
      findings: [
        {
          id: "f-1",
          type: "Vulnerability",
          severity: "HIGH",
          fileLocation: "src/server.ts",
          lineStart: 10,
        },
      ],
      pullRequest: {
        id: "pr-1",
        prNumber: 99,
        title: "Update API endpoint",
        repository: { id: "repo-1", fullName: "acme/api", userId: "user-123" },
        scans: [
          {
            id: "scan-2",
            headSha: "sha2222222",
            createdAt: new Date("2026-11-21T10:00:00Z"),
            findings: [],
          },
          {
            id: "scan-1",
            headSha: "sha1111111",
            createdAt: new Date("2026-11-20T10:00:00Z"),
            findings: [],
          },
        ],
      },
    });

    const jsx = await ScanDetailPage({ params: Promise.resolve({ id: "scan-2" }) });
    render(jsx);

    expect(screen.getByText(/Scan for commit sha2222/i)).toBeInTheDocument();
    expect(screen.getByText(/PR #99/i)).toBeInTheDocument();
    expect(screen.getAllByText("src/server.ts:10").length).toBeGreaterThanOrEqual(1);
    expect(screen.getByTestId("scan-comparison-view")).toBeInTheDocument();

    // Missing timing and token usage render as Unknown, never 0
    const telemetryBox = screen.getByTestId("scan-telemetry-summary");
    expect(telemetryBox.textContent).toContain("Unknown");
  });

  it("displays recorded scan duration and prompt/completion/total token counts (#2544)", async () => {
    authMock.mockResolvedValueOnce({ user: { id: "user-123" } });
    scanResultFindFirstMock.mockResolvedValueOnce({
      id: "scan-3",
      headSha: "sha3333333",
      createdAt: new Date("2026-12-07T10:00:00Z"),
      startedAt: new Date("2026-12-07T10:00:00Z"),
      completedAt: new Date("2026-12-07T10:00:01.850Z"),
      durationMs: 1850,
      promptTokens: 1200,
      completionTokens: 350,
      totalTokens: 1550,
      riskScore: 0,
      policyDecision: "PASS",
      findings: [],
      pullRequest: {
        id: "pr-1",
        prNumber: 99,
        title: "Add auth telemetry",
        repository: { id: "repo-1", fullName: "acme/api", userId: "user-123" },
        scans: [{ id: "scan-3", headSha: "sha3333333", createdAt: new Date(), findings: [] }],
      },
    });

    const jsx = await ScanDetailPage({ params: Promise.resolve({ id: "scan-3" }) });
    render(jsx);

    const telemetryBox = screen.getByTestId("scan-telemetry-summary");
    expect(telemetryBox).toHaveTextContent("1.85s");
    expect(telemetryBox).toHaveTextContent("1,200");
    expect(telemetryBox).toHaveTextContent("350");
    expect(telemetryBox).toHaveTextContent("1,550");
    expect(screen.queryByTestId("scan-cached-badge")).toBeNull();
  });

  it("displays Cached result badge when the scan record reused cached results (#2731)", async () => {
    authMock.mockResolvedValueOnce({ user: { id: "user-123" } });
    scanResultFindFirstMock.mockResolvedValueOnce({
      id: "scan-cached",
      headSha: "sha4444444",
      createdAt: new Date("2026-12-14T10:00:00Z"),
      reusedFromCache: true,
      gateConfig: { reusedFromCache: true, cacheStatus: "reused from cache" },
      riskScore: 0,
      policyDecision: "PASS",
      findings: [],
      pullRequest: {
        id: "pr-1",
        prNumber: 99,
        title: "Clean rebase",
        repository: { id: "repo-1", fullName: "acme/api", userId: "user-123" },
        scans: [{ id: "scan-cached", headSha: "sha4444444", createdAt: new Date(), findings: [] }],
      },
    });

    const jsx = await ScanDetailPage({ params: Promise.resolve({ id: "scan-cached" }) });
    render(jsx);

    expect(screen.getByTestId("scan-cached-badge")).toHaveTextContent("Cached result");
  });
});
