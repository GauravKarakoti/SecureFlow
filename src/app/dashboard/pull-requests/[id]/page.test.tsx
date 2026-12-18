/**
 * @vitest-environment jsdom
 */
import "@testing-library/jest-dom/vitest";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen } from "@testing-library/react";
import { REDACTION_PLACEHOLDER } from "@/lib/armor/secret-masking";

const { authMock, pullRequestFindFirstMock, redirectMock, notFoundMock } = vi.hoisted(() => ({
  authMock: vi.fn(),
  pullRequestFindFirstMock: vi.fn(),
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
    pullRequest: { findFirst: pullRequestFindFirstMock },
  },
}));
vi.mock("next/navigation", () => ({ redirect: redirectMock, notFound: notFoundMock }));

import PullRequestDetailPage from "./page";

describe("PullRequestDetailPage (/dashboard/pull-requests/[id]) (#1923)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("redirects unauthenticated users to signin", async () => {
    authMock.mockResolvedValueOnce(null);

    await expect(
      PullRequestDetailPage({ params: Promise.resolve({ id: "pr-1" }) }),
    ).rejects.toThrow("NEXT_REDIRECT: /api/auth/signin");
  });

  it("triggers notFound when PR does not exist or user lacks access", async () => {
    authMock.mockResolvedValueOnce({ user: { id: "user-123" } });
    pullRequestFindFirstMock.mockResolvedValueOnce(null);

    await expect(
      PullRequestDetailPage({ params: Promise.resolve({ id: "pr-missing" }) }),
    ).rejects.toThrow("NEXT_NOT_FOUND");

    expect(pullRequestFindFirstMock).toHaveBeenCalledWith(
      expect.objectContaining({
        where: {
          id: "pr-missing",
          repository: { userId: "user-123" },
        },
      }),
    );
  });

  it("renders PR details and scan comparison view when PR is found", async () => {
    authMock.mockResolvedValueOnce({ user: { id: "user-123" } });
    pullRequestFindFirstMock.mockResolvedValueOnce({
      id: "pr-1",
      prNumber: 42,
      title: "Fix critical auth token leak",
      status: "PASS",
      createdAt: new Date("2026-11-20T10:00:00Z"),
      authorLogin: "alice",
      repository: {
        id: "repo-1",
        fullName: "acme/api",
        userId: "user-123",
      },
      scans: [
        {
          id: "scan-2",
          headSha: "sha2222222",
          createdAt: new Date("2026-11-21T10:00:00Z"),
          riskScore: 0,
          policyDecision: "PASS",
          gateConfig: {
            stageTimings: {
              diffFetchMs: 250,
              llmMs: 1800,
              postingMs: 110,
              totalMs: 2160,
            },
          },
          findings: [],
        },
        {
          id: "scan-1",
          headSha: "sha1111111",
          createdAt: new Date("2026-11-20T10:00:00Z"),
          riskScore: 25,
          policyDecision: "BLOCK",
          findings: [
            {
              id: "f-1",
              fingerprint: "fp-1",
              type: "Secret",
              severity: "CRITICAL",
              fileLocation: "src/auth.ts",
            },
          ],
        },
      ],
    });

    const jsx = await PullRequestDetailPage({ params: Promise.resolve({ id: "pr-1" }) });
    render(jsx);

    expect(screen.getByText("Fix critical auth token leak")).toBeInTheDocument();
    expect(screen.getByText("#42")).toBeInTheDocument();
    expect(screen.getByText("acme/api")).toBeInTheDocument();
    expect(screen.getByTestId("scan-comparison-view")).toBeInTheDocument();
    expect(screen.getByText("Diff fetch: 250ms")).toBeInTheDocument();
    expect(screen.getByText("LLM: 1.8s")).toBeInTheDocument();
    expect(screen.getByText("Posting: 110ms")).toBeInTheDocument();

    const downloadLink = screen.getByTestId("download-pr-report");
    expect(downloadLink).toHaveAttribute("href", "/api/pull-requests/pr-1/report");
    expect(downloadLink).toHaveAttribute("download");
  });

  it("renders cleanly with empty state when PR has no scan history (#2550)", async () => {
    authMock.mockResolvedValueOnce({ user: { id: "user-123" } });
    pullRequestFindFirstMock.mockResolvedValueOnce({
      id: "pr-empty",
      prNumber: 77,
      title: "WIP: initial draft PR",
      status: "REVIEW_REQUIRED",
      createdAt: new Date("2026-11-22T10:00:00Z"),
      authorLogin: "bob",
      repository: {
        id: "repo-1",
        fullName: "acme/api",
        userId: "user-123",
      },
      scans: [],
    });

    const jsx = await PullRequestDetailPage({ params: Promise.resolve({ id: "pr-empty" }) });
    render(jsx);

    expect(screen.getByText("WIP: initial draft PR")).toBeInTheDocument();
    expect(screen.getByText("0 scans recorded")).toBeInTheDocument();
    expect(screen.getByTestId("pr-scan-history-empty")).toBeInTheDocument();
    expect(screen.getByText("No scans recorded yet")).toBeInTheDocument();
  });

  it("preselects requested scans from searchParams and masks secret snippets server-side (#2736)", async () => {
    const rawSecret = ["ghp", "1234567890abcdefghijklmnopqrstuvwxyz"].join("_");
    authMock.mockResolvedValueOnce({ user: { id: "user-123" } });
    pullRequestFindFirstMock.mockResolvedValueOnce({
      id: "pr-1",
      prNumber: 55,
      title: "Multi-scan secret redaction check",
      status: "BLOCKED",
      createdAt: new Date("2026-11-20T10:00:00Z"),
      authorLogin: "alice",
      repository: {
        id: "repo-1",
        fullName: "acme/api",
        userId: "user-123",
      },
      scans: [
        {
          id: "scan-3",
          headSha: "sha3333333",
          createdAt: new Date("2026-11-22T10:00:00Z"),
          riskScore: 40,
          policyDecision: "BLOCK",
          findings: [
            {
              id: "f-3",
              fingerprint: "fp-secret",
              type: "Secret",
              severity: "CRITICAL",
              fileLocation: "src/secret.ts",
              codeSnippet: `const gh = "${rawSecret}";`,
            },
          ],
        },
        {
          id: "scan-2",
          headSha: "sha2222222",
          createdAt: new Date("2026-11-21T10:00:00Z"),
          riskScore: 0,
          policyDecision: "PASS",
          findings: [],
        },
        {
          id: "scan-1",
          headSha: "sha1111111",
          createdAt: new Date("2026-11-20T10:00:00Z"),
          riskScore: 0,
          policyDecision: "PASS",
          findings: [],
        },
      ],
    });

    const jsx = await PullRequestDetailPage({
      params: Promise.resolve({ id: "pr-1" }),
      searchParams: Promise.resolve({ baseScanId: "scan-1", targetScanId: "scan-3" }),
    });
    render(jsx);

    const baseSelect = screen.getByLabelText(/Base Scan/i) as HTMLSelectElement;
    const targetSelect = screen.getByLabelText(/Target Scan/i) as HTMLSelectElement;
    expect(baseSelect.value).toBe("scan-1");
    expect(targetSelect.value).toBe("scan-3");
    expect(screen.queryByText(new RegExp(rawSecret))).not.toBeInTheDocument();
    expect(
      screen.getByText(new RegExp(REDACTION_PLACEHOLDER.replace(/[[\]]/g, "\\$&"))),
    ).toBeInTheDocument();
  });
});
