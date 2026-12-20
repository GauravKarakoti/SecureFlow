/**
 * @vitest-environment jsdom
 */
import "@testing-library/jest-dom/vitest";
import { afterEach, describe, it, expect, vi } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import React from "react";
import { getUserFindings } from "@/lib/actions/findings";
import FindingsClient from "./findings-client";

let currentParams = new URLSearchParams();

vi.mock("@/lib/actions/findings", () => ({ getUserFindings: vi.fn() }));

afterEach(() => {
  currentParams = new URLSearchParams();
  vi.mocked(getUserFindings).mockReset();
});

// Mock Next.js app router hooks
vi.mock("next/navigation", () => ({
  useRouter: () => ({
    push: vi.fn(),
    replace: vi.fn(),
    prefetch: vi.fn(),
  }),
  usePathname: () => "/dashboard/findings",
  useSearchParams: () => currentParams,
}));

// Mock react-countup
vi.mock("react-countup", () => ({
  default: ({ end }: { end: number }) => <span>{end}</span>,
}));

// Mock streaming-explanation component
vi.mock("@/components/streaming-explanation", () => ({
  default: () => <div data-testid="streaming-explanation">Explanation</div>,
}));

// Mock triage controls
vi.mock("./finding-triage-controls", () => ({
  default: () => <div data-testid="triage-controls">Triage Controls</div>,
}));

// Mock BulkRemediationBar to avoid "Cannot read properties of undefined (reading 'length')"
// when FindingsClient renders it without an active selection in standard tests.
vi.mock("./bulk-remediation-bar", () => ({
  default: () => <div data-testid="bulk-remediation-bar-mock" />,
}));

describe("FindingsClient Component (#633)", () => {
  const mockStats = {
    criticalSecrets: 4,
    vulnerabilities: 9,
    misconfigs: 2,
    other: 0,
  };

  // Cast to any[] to bypass the strict FindingRow interface requirements
  const mockFindings: any[] = [
    {
      id: "f-1",
      type: "SECRET",
      severity: "CRITICAL",
      fileLocation: "src/config/keys.ts",
      codeSnippet: "API_SECRET = '123'",
      explanation: "Hardcoded secret leak.",
      remediation: "Rotate key.",
      promptInjectionSuspected: false,
      repositoryId: "repo-1",
      fingerprint: "fp-1",
      triageStatus: "OPEN",
    },
    {
      id: "f-2",
      type: "VULNERABILITY",
      severity: "HIGH",
      fileLocation: "src/auth/token.ts",
      codeSnippet: "jwt.decode(token)",
      explanation: "Unverified token payload.",
      remediation: "Verify signature.",
      promptInjectionSuspected: true,
      repositoryId: "repo-1",
      fingerprint: "fp-2",
      triageStatus: "RESOLVED",
    },
  ];

  // Base props structured for reuse across tests
  const defaultProps = {
    findings: mockFindings,
    stats: mockStats,
    total: 2,
    page: 1,
    pageSize: 50,
    totalPages: 1,
    filterOptions: { repositories: [], types: [], severities: [] },
  };

  it("renders stat boxes with correct values", () => {
    render(<FindingsClient {...defaultProps} />);

    expect(screen.getByText("Security Findings")).toBeInTheDocument();
    expect(screen.getByText("Critical Secrets")).toBeInTheDocument();
    expect(screen.getByText("Vulnerabilities")).toBeInTheDocument();
    expect(screen.getByText("Misconfigs")).toBeInTheDocument();
    expect(screen.getByText("Other")).toBeInTheDocument();
    expect(screen.getByText("2 Findings")).toBeInTheDocument();
  });

  it("renders finding items and handles prompt injection and triage badges", () => {
    render(<FindingsClient {...defaultProps} />);

    expect(screen.getByText("SECRET Detected")).toBeInTheDocument();
    expect(screen.getByText("VULNERABILITY Detected")).toBeInTheDocument();
    expect(screen.getByText("src/config/keys.ts")).toBeInTheDocument();
    expect(screen.getByText("src/auth/token.ts")).toBeInTheDocument();

    expect(screen.getByText("⚠️ Verify manually")).toBeInTheDocument();
    expect(screen.getByText("Resolved")).toBeInTheDocument();
  });

  it("links each finding to its permalink detail page", () => {
    render(<FindingsClient {...defaultProps} />);

    const link1 = screen.getByRole("link", { name: "View finding f-1 details" });
    expect(link1).toHaveAttribute("href", "/dashboard/findings/f-1");

    const link2 = screen.getByRole("link", { name: "View finding f-2 details" });
    expect(link2).toHaveAttribute("href", "/dashboard/findings/f-2");
  });

  it("masks secret tokens inside expanded finding snippets (#2599)", () => {
    const rawSecret = "sk-ant-api03-abcdef1234567890abcdef12345678901234";
    render(
      <FindingsClient
        {...defaultProps}
        findings={[
          {
            ...mockFindings[0],
            codeSnippet: `const key = "${rawSecret}";`,
          },
        ]}
        total={1}
      />,
    );

    const trigger = screen.getByText("src/config/keys.ts").closest("button");
    expect(trigger).not.toBeNull();
    fireEvent.click(trigger!);

    expect(document.body.textContent).not.toContain(rawSecret);
    expect(document.body.textContent).toContain("REDACTED");
  });

  it("renders empty state when findings array is empty", () => {
    render(
      <FindingsClient
        {...defaultProps}
        findings={[]}
        total={0}
        stats={{ ...mockStats, criticalSecrets: 0, vulnerabilities: 0, misconfigs: 0 }}
      />,
    );

    expect(screen.getByText("No Security Findings")).toBeInTheDocument();
    expect(
      screen.getByText("Great news! Your repositories are currently secure."),
    ).toBeInTheDocument();
  });

  it("links Export CSV to the server export with the current filters, minus paging", () => {
    // The export must cover the filtered total, not the page in the browser.
    currentParams = new URLSearchParams(
      "severity=CRITICAL&q=token&sort=severity&page=3&pageSize=100",
    );
    try {
      render(<FindingsClient {...defaultProps} total={340} />);
      const link = screen.getByRole("link", { name: /Export CSV/ });
      expect(link).toHaveAttribute(
        "href",
        "/api/findings/export?severity=CRITICAL&q=token&sort=severity",
      );
      expect(link).toHaveAttribute("download");
    } finally {
      currentParams = new URLSearchParams();
    }
  });

  it("disables Export CSV when nothing matches", () => {
    render(<FindingsClient {...defaultProps} findings={[]} total={0} />);
    expect(screen.getByRole("button", { name: /Export CSV/ })).toBeDisabled();
    expect(screen.queryByRole("link", { name: /Export CSV/ })).toBeNull();
  });

  it("links Export JSON to the server export with format=json and current filters and sorting, minus paging", () => {
    currentParams = new URLSearchParams("severity=CRITICAL&sort=oldest&page=3&pageSize=100");
    try {
      render(<FindingsClient {...defaultProps} total={340} />);
      const link = screen.getByRole("link", { name: /Export JSON/ });
      expect(link).toHaveAttribute(
        "href",
        "/api/findings/export?severity=CRITICAL&sort=oldest&format=json",
      );
      expect(link).toHaveAttribute("download");
    } finally {
      currentParams = new URLSearchParams();
    }
  });

  it("disables Export JSON when nothing matches", () => {
    render(<FindingsClient {...defaultProps} findings={[]} total={0} />);
    expect(screen.getByRole("button", { name: /Export JSON/ })).toBeDisabled();
    expect(screen.queryByRole("link", { name: /Export JSON/ })).toBeNull();
  });

  it("renders themed Heist Risk Score and Vault Integrity Status metrics (#1711)", () => {
    render(<FindingsClient {...defaultProps} />);
    expect(screen.getByText("Heist Risk Score")).toBeInTheDocument();
    expect(screen.getByText("Vault Integrity Status")).toBeInTheDocument();
  });

  it("links Shareable Report to the HTML report export with active query filters", () => {
    currentParams = new URLSearchParams("severity=CRITICAL&q=token");
    try {
      render(<FindingsClient {...defaultProps} total={12} />);
      const link = screen.getByRole("link", { name: /Shareable Report/ });
      expect(link).toHaveAttribute(
        "href",
        "/api/findings/export?severity=CRITICAL&q=token&format=html",
      );
      expect(link).toHaveAttribute("target", "_blank");
    } finally {
      currentParams = new URLSearchParams();
    }
  });

  it("renders 'resolved by commit abc1234' badge when finding is resolved (#1869)", () => {
    const resolvedFinding: any = {
      id: "f-resolved",
      type: "SECRET",
      severity: "HIGH",
      fileLocation: "src/auth/token.ts",
      codeSnippet: "API_KEY = 'secret'",
      explanation: "Hardcoded secret.",
      remediation: "Move to env.",
      promptInjectionSuspected: false,
      fingerprint: "fp-res-1",
      createdAt: new Date("2026-11-18T10:00:00Z"),
      repositoryId: "repo-1",
      repositoryFullName: "acme/api",
      pullRequestNumber: 42,
      triageStatus: "RESOLVED",
      resolvedCommitSha: "abc1234567890",
    };

    render(<FindingsClient {...defaultProps} findings={[resolvedFinding]} total={1} />);
    expect(screen.getByText("resolved by commit abc1234")).toBeInTheDocument();
  });

  it("renders expiry date badge on finding with triageExpiresAt (#1890)", () => {
    const futureDate = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000);
    const expiringFinding: any = {
      id: "f-expiring",
      type: "SECRET",
      severity: "MEDIUM",
      fileLocation: "src/auth/key.ts",
      codeSnippet: "KEY = 'test'",
      explanation: "Test secret.",
      remediation: "Remove.",
      promptInjectionSuspected: false,
      fingerprint: "fp-exp-1",
      createdAt: new Date(),
      repositoryId: "repo-1",
      repositoryFullName: "acme/api",
      pullRequestNumber: 1,
      triageStatus: "DISMISSED",
      triageExpiresAt: futureDate,
    };

    render(<FindingsClient {...defaultProps} findings={[expiringFinding]} total={1} />);
    expect(
      screen.getByText(new RegExp(`expires on ${futureDate.toLocaleDateString()}`)),
    ).toBeInTheDocument();
  });

  it("renders note badge when finding was auto-reopened from expired dismissal (#1890)", () => {
    const reopenedFinding: any = {
      id: "f-reopened",
      type: "VULNERABILITY",
      severity: "HIGH",
      fileLocation: "src/api/handler.ts",
      codeSnippet: "vuln()",
      explanation: "SQL injection.",
      remediation: "Use params.",
      promptInjectionSuspected: false,
      fingerprint: "fp-reopened-1",
      createdAt: new Date(),
      repositoryId: "repo-1",
      repositoryFullName: "acme/api",
      pullRequestNumber: 1,
      triageStatus: "OPEN",
      triageNote: "previous dismissal expired on 2026-11-20",
    };

    render(<FindingsClient {...defaultProps} findings={[reopenedFinding]} total={1} />);
    expect(screen.getByText(/previous dismissal expired on 2026-11-20/)).toBeInTheDocument();
  });

  it("renders note count badge when finding has notes (#1920)", () => {
    const findingWithNotes: any = {
      ...mockFindings[0],
      noteCount: 3,
    };

    render(<FindingsClient {...defaultProps} findings={[findingWithNotes]} total={1} />);

    const badge = screen.getByTestId("finding-note-count");
    expect(badge).toBeInTheDocument();
    expect(badge).toHaveTextContent("3");
    expect(badge).toHaveAttribute("title", "3 reviewer notes");
  });

  it("preserves active page and query filters in finding detail links via returnTo", () => {
    currentParams = new URLSearchParams("page=3&pageSize=50&severity=HIGH");
    render(<FindingsClient {...defaultProps} />);

    const detailLinks = screen.getAllByRole("link", { name: /details/i });
    expect(detailLinks[0]).toHaveAttribute(
      "href",
      "/dashboard/findings/f-1?returnTo=%2Fdashboard%2Ffindings%3Fpage%3D3%26pageSize%3D50%26severity%3DHIGH",
    );
    currentParams = new URLSearchParams();
  });

  it("renders skeleton rows when changing page size or loading a new page", () => {
    render(<FindingsClient {...defaultProps} total={100} pageSize={20} />);

    // Change page size via the pagination selector
    const pageSizeSelect = screen.getByRole("combobox", { name: /rows per page/i });
    fireEvent.change(pageSizeSelect, { target: { value: "50" } });

    // Verify skeleton loading container and rows are displayed
    const skeletonContainer = screen.getByTestId("findings-skeleton-loading");
    expect(skeletonContainer).toBeInTheDocument();
    expect(skeletonContainer).toHaveAttribute("aria-busy", "true");

    const skeletonRows = screen.getAllByTestId("finding-skeleton-row");
    expect(skeletonRows.length).toBeGreaterThan(0);
  });

  it.each([
    ["from=2026-11-01", { from: "2026-11-01" }],
    ["to=2026-11-30", { to: "2026-11-30" }],
    ["assignee=assigned_to_me", { assignee: "me" }],
    ["expiring=true", { expiring: "14d" }],
    ["source=post-merge", { source: "post_merge" }],
    ["tab=prs", { tab: "prs" }],
    ["tag=baseline", { tag: "BASELINE" }],
    ["path=src%2Fapi", { pathPrefix: "src/api" }],
    ["pathPrefix=src%2Fapi", { pathPrefix: "src/api" }],
  ])("preserves %s when loading more findings", async (query, expectedFilter) => {
    currentParams = new URLSearchParams(query);
    vi.mocked(getUserFindings).mockResolvedValueOnce({
      ...defaultProps,
      findings: [],
      nextCursor: null,
    });
    render(<FindingsClient {...defaultProps} nextCursor="next-page" />);

    fireEvent.click(screen.getByRole("button", { name: "Load more findings" }));

    expect(getUserFindings).toHaveBeenCalledWith(expect.objectContaining(expectedFilter));
    await waitFor(() => {
      expect(screen.queryByRole("button", { name: "Load more findings" })).not.toBeInTheDocument();
    });
  });

  it("keeps combined filters while appending findings and advancing the forward cursor", async () => {
    currentParams = new URLSearchParams(
      "q=+token+&severity=critical,high&severity=medium&type=secret&type=vulnerability" +
        "&status=open,resolved&repo=repo-1&sort=oldest&from=2026-11-30&to=2026-11-01" +
        "&assignee=unassigned&expiring=14&source=post-merge&tab=post-merge&tag=post_merge" +
        "&path=src%2Fauth&cursor=url-cursor&dir=prev&page=4&pageSize=100&limit=25",
    );
    const lastFinding = { ...mockFindings[1], id: "f-3", fileLocation: "src/auth/session.ts" };
    vi.mocked(getUserFindings)
      .mockResolvedValueOnce({ ...defaultProps, findings: [mockFindings[1]], nextCursor: "page-3" })
      .mockResolvedValueOnce({ ...defaultProps, findings: [lastFinding], nextCursor: null });
    render(<FindingsClient {...defaultProps} findings={[mockFindings[0]]} nextCursor="page-2" />);

    const expectedQuery = {
      page: 1,
      pageSize: 50,
      cursorDir: "next",
      search: "token",
      severity: ["CRITICAL", "HIGH", "MEDIUM"],
      type: ["SECRET", "VULNERABILITY"],
      status: ["OPEN", "RESOLVED"],
      repositoryId: "repo-1",
      sort: "oldest",
      from: "2026-11-01",
      to: "2026-11-30",
      assignee: "unassigned",
      expiring: "14d",
      source: "post_merge",
      tab: "post-merge",
      tag: "POST_MERGE",
      pathPrefix: "src/auth",
    };
    fireEvent.click(screen.getByRole("button", { name: "Load more findings" }));
    expect(await screen.findByText("src/auth/token.ts")).toBeInTheDocument();
    expect(getUserFindings).toHaveBeenNthCalledWith(
      1,
      expect.objectContaining({ ...expectedQuery, cursor: "page-2" }),
    );

    fireEvent.click(screen.getByRole("button", { name: "Load more findings" }));
    expect(await screen.findByText("src/auth/session.ts")).toBeInTheDocument();
    expect(getUserFindings).toHaveBeenNthCalledWith(
      2,
      expect.objectContaining({ ...expectedQuery, cursor: "page-3" }),
    );
    expect(screen.getByText("src/config/keys.ts")).toBeInTheDocument();
    expect(screen.getByText("src/auth/token.ts")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Load more findings" })).not.toBeInTheDocument();
  });

  it("copies plain-text finding summary from finding card without code snippet by default (#2589)", async () => {
    const originalDescriptor = Object.getOwnPropertyDescriptor(navigator, "clipboard");
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText },
    });

    try {
      render(<FindingsClient {...defaultProps} findings={[mockFindings[0]]} total={1} />);

      const copyBtn = screen.getByRole("button", {
        name: "Copy summary for SECRET in src/config/keys.ts",
      });
      fireEvent.click(copyBtn);

      await waitFor(() => {
        expect(screen.getByText("Copied")).toBeInTheDocument();
      });

      const copiedText = writeText.mock.calls[0]?.[0] as string;
      expect(copiedText).toContain("Policy: SECRET");
      expect(copiedText).toContain("File: src/config/keys.ts");
      expect(copiedText).toContain("Severity: CRITICAL");
      expect(copiedText).toContain("Remediation: Rotate key.");
      expect(copiedText).not.toContain("API_SECRET = '123'");
    } finally {
      if (originalDescriptor) {
        Object.defineProperty(navigator, "clipboard", originalDescriptor);
      } else {
        delete (navigator as { clipboard?: unknown }).clipboard;
      }
    }
  });

  it("renders CWE and OWASP category badges with links to official documentation (#2655)", () => {
    render(
      <FindingsClient
        {...defaultProps}
        findings={[
          {
            ...mockFindings[0],
            cwe: "CWE-89",
            owaspCategory: "A03:2021",
          },
        ]}
        total={1}
      />,
    );

    const cweBadge = screen.getByTestId("cwe-badge");
    expect(cweBadge).toHaveTextContent("CWE-89");
    expect(screen.getByRole("link", { name: /view definition for cwe-89/i })).toHaveAttribute(
      "href",
      "https://cwe.mitre.org/data/definitions/89.html",
    );

    const owaspBadge = screen.getByTestId("owasp-badge");
    expect(owaspBadge).toHaveTextContent("A03:2021");
    expect(screen.getByRole("link", { name: /view owasp category a03:2021/i })).toHaveAttribute(
      "href",
      "https://owasp.org/Top10/A03_2021-Injection/",
    );
  });

  it("renders confidence badges with normalized fallback to MEDIUM in Findings table (#2656)", () => {
    render(
      <FindingsClient
        {...defaultProps}
        findings={[
          {
            ...mockFindings[0],
            confidence: "HIGH",
            confidenceReason: "Confirmed active API credential",
          },
          {
            ...mockFindings[1],
            // omit confidence to test MEDIUM default
          },
        ]}
      />,
    );

    const badges = screen.getAllByTestId("finding-confidence");
    expect(badges).toHaveLength(2);
    expect(badges[0]).toHaveTextContent("HIGH confidence");
    expect(badges[0]).toHaveAttribute("title", "HIGH confidence: Confirmed active API credential");
    expect(badges[1]).toHaveTextContent("MEDIUM confidence");
  });
});
