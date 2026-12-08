/**
 * @vitest-environment jsdom
 */
import "@testing-library/jest-dom/vitest";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";

const {
  authMock,
  findFirstMock,
  findUniqueMock,
  auditLogFindManyMock,
  findingNoteFindManyMock,
  redirectMock,
  notFoundMock,
} = vi.hoisted(() => ({
  authMock: vi.fn(),
  findFirstMock: vi.fn(),
  findUniqueMock: vi.fn(),
  auditLogFindManyMock: vi.fn(),
  findingNoteFindManyMock: vi.fn(),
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
    finding: { findFirst: findFirstMock },
    findingTriage: { findUnique: findUniqueMock },
    findingNote: { findMany: findingNoteFindManyMock },
    auditLog: { findMany: auditLogFindManyMock },
  },
}));
vi.mock("next/navigation", () => ({
  redirect: redirectMock,
  notFound: notFoundMock,
  useRouter: () => ({
    push: vi.fn(),
    replace: vi.fn(),
    refresh: vi.fn(),
  }),
}));

vi.mock("@/components/findings/finding-audio-player", () => ({
  default: (props: {
    findingId: string;
    findingType: string;
    severity: string;
    autoFetch: boolean;
  }) => (
    <div
      data-testid="audio-player"
      data-finding-id={props.findingId}
      data-type={props.findingType}
      data-severity={props.severity}
      data-auto-fetch={String(props.autoFetch)}
    />
  ),
}));

vi.mock("@/components/streaming-explanation", () => ({
  default: (props: { findingId: string; storedExplanation: string }) => (
    <div data-testid="streaming-explanation" data-finding-id={props.findingId}>
      {props.storedExplanation}
    </div>
  ),
}));

vi.mock("./finding-actions", () => ({
  default: (props: {
    findingId: string;
    initialSeverity: string;
    initialTriageStatus?: string;
    initialNote?: string;
  }) => (
    <div
      data-testid="finding-actions"
      data-finding-id={props.findingId}
      data-severity={props.initialSeverity}
      data-triage-status={props.initialTriageStatus}
      data-note={props.initialNote}
    />
  ),
}));

vi.mock("../finding-notes-thread", () => ({
  default: (props: { findingId: string }) => (
    <div data-testid="finding-notes-thread" data-finding-id={props.findingId} />
  ),
}));

import FindingDetailPage from "./page";

const baseFinding = {
  id: "finding-1",
  type: "SQL Injection",
  severity: "CRITICAL",
  fileLocation: "src/api/users.ts",
  fingerprint: "fp-123456",
  explanation: "User input is concatenated into a SQL string.",
  remediation: "Use parameterized queries.",
  codeSnippet: "db.query(sql + id)",
  promptInjectionSuspected: false,
  scanResult: {
    pullRequest: {
      prNumber: 42,
      repository: { id: "repo-1", fullName: "acme/widgets" },
    },
  },
};

async function renderPage(id = "finding-1") {
  render(await FindingDetailPage({ params: Promise.resolve({ id }) }));
}

describe("FindingDetailPage server component (#1372, #1465)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    authMock.mockResolvedValue({ user: { id: "user-1" } });
    findFirstMock.mockResolvedValue(baseFinding);
    findUniqueMock.mockResolvedValue({
      status: "OPEN",
      note: "Initial pending triage",
    });
    auditLogFindManyMock.mockResolvedValue([]);
    findingNoteFindManyMock.mockResolvedValue([]);
  });

  it("redirects unauthenticated visitors to sign in without querying the database", async () => {
    authMock.mockResolvedValue(null);

    await expect(
      FindingDetailPage({ params: Promise.resolve({ id: "finding-1" }) }),
    ).rejects.toThrow("NEXT_REDIRECT: /api/auth/signin");
    expect(findFirstMock).not.toHaveBeenCalled();
    expect(findUniqueMock).not.toHaveBeenCalled();
  });

  it("scopes the lookup to findings owned by the signed-in user", async () => {
    await renderPage("finding-9");

    expect(findFirstMock).toHaveBeenCalledTimes(1);
    expect(findFirstMock.mock.calls[0][0].where).toEqual({
      id: "finding-9",
      scanResult: { pullRequest: { repository: { userId: "user-1" } } },
    });
  });

  it("queries FindingTriage for initial status using repository ID and fingerprint", async () => {
    await renderPage();

    expect(findUniqueMock).toHaveBeenCalledWith({
      where: {
        repositoryId_fingerprint: {
          repositoryId: "repo-1",
          fingerprint: "fp-123456",
        },
      },
      include: {
        assignee: {
          select: {
            id: true,
            name: true,
            email: true,
            codename: true,
            image: true,
          },
        },
      },
    });
  });

  it("renders FindingActions with initial finding and triage data", async () => {
    findUniqueMock.mockResolvedValue({
      status: "RESOLVED",
      note: "Patched via PR #43",
    });

    await renderPage();

    const actions = screen.getByTestId("finding-actions");
    expect(actions).toBeInTheDocument();
    expect(actions.dataset.findingId).toBe("finding-1");
    expect(actions.dataset.severity).toBe("CRITICAL");
    expect(actions.dataset.triageStatus).toBe("RESOLVED");
    expect(actions.dataset.note).toBe("Patched via PR #43");
  });

  it("renders FindingNotesThread with the finding ID (#1920)", async () => {
    findingNoteFindManyMock.mockResolvedValue([{ id: "note-1", text: "Important context" }]);

    await renderPage();

    const thread = screen.getByTestId("finding-notes-thread");
    expect(thread).toBeInTheDocument();
    expect(thread.dataset.findingId).toBe("finding-1");
  });

  it("returns a not-found response when the finding is missing or owned by someone else", async () => {
    findFirstMock.mockResolvedValue(null);

    await expect(FindingDetailPage({ params: Promise.resolve({ id: "nope" }) })).rejects.toThrow(
      "NEXT_NOT_FOUND",
    );
    expect(notFoundMock).toHaveBeenCalledTimes(1);
  });

  it("renders the finding header with type, themed severity, repository, PR and file", async () => {
    await renderPage();

    expect(screen.getByText("SQL Injection Detected")).toBeInTheDocument();
    expect(screen.getByText("Interpol Breach")).toBeInTheDocument();
    expect(screen.getByText(/acme\/widgets/)).toBeInTheDocument();
    expect(screen.getByText(/PR #42/)).toBeInTheDocument();
    expect(screen.getByText(/src\/api\/users\.ts/)).toBeInTheDocument();
    expect(screen.queryByText(/Verify manually/)).not.toBeInTheDocument();
  });

  it("flags findings where prompt injection is suspected", async () => {
    findFirstMock.mockResolvedValue({ ...baseFinding, promptInjectionSuspected: true });

    await renderPage();

    expect(screen.getByText(/Verify manually/)).toBeInTheDocument();
  });

  it("wires the audio debrief player without auto-fetching audio", async () => {
    await renderPage();

    expect(screen.getByText("Audio Debrief")).toBeInTheDocument();
    const player = screen.getByTestId("audio-player");
    expect(player.dataset.findingId).toBe("finding-1");
    expect(player.dataset.type).toBe("SQL Injection");
    expect(player.dataset.severity).toBe("CRITICAL");
    expect(player.dataset.autoFetch).toBe("false");
  });

  it("passes the stored explanation to the streaming explanation panel", async () => {
    await renderPage();

    const explanation = screen.getByTestId("streaming-explanation");
    expect(explanation.dataset.findingId).toBe("finding-1");
    expect(explanation).toHaveTextContent("User input is concatenated into a SQL string.");
  });

  it("shows the stored remediation guidance and source snippet", async () => {
    await renderPage();

    expect(screen.getByText("Remediation Guidance")).toBeInTheDocument();
    expect(screen.getByText("Use parameterized queries.")).toBeInTheDocument();
    expect(screen.getByText("db.query(sql + id)")).toBeInTheDocument();
  });

  it("falls back to placeholder copy when explanation, remediation and snippet are empty", async () => {
    findFirstMock.mockResolvedValue({
      ...baseFinding,
      explanation: null,
      remediation: null,
      codeSnippet: null,
    });

    await renderPage();

    expect(screen.getByTestId("streaming-explanation")).toHaveTextContent(
      "No explanation provided.",
    );
    expect(
      screen.getByText(
        "Follow standard security practices to sanitize input and isolate privileges.",
      ),
    ).toBeInTheDocument();
    expect(screen.getByText("Code snippet unavailable.")).toBeInTheDocument();
  });

  it("links to the findings list and to the AI remediation page for this finding", async () => {
    await renderPage();

    expect(screen.getByRole("link", { name: /Back to Findings/ })).toHaveAttribute(
      "href",
      "/dashboard/findings",
    );
    expect(screen.getByRole("link", { name: /AI Remediation/ })).toHaveAttribute(
      "href",
      "/dashboard/findings/finding-1/remediation",
    );
  });

  it("redacts sensitive secrets in the displayed code snippet", async () => {
    findFirstMock.mockResolvedValue({
      ...baseFinding,
      codeSnippet: 'const apiKey = "sk-ant-api03-abcdef1234567890abcdef12345678901234";',
    });

    await renderPage();

    expect(screen.queryByText(/sk-ant-api03/)).not.toBeInTheDocument();
    expect(screen.getByText(/REDACTED/i)).toBeInTheDocument();
  });

  it("displays line numbers and policy decision when present", async () => {
    findFirstMock.mockResolvedValue({
      ...baseFinding,
      lineStart: 12,
      lineEnd: 24,
      scanResult: {
        ...baseFinding.scanResult,
        policyDecision: "BLOCK",
      },
    });

    await renderPage();

    expect(screen.getByText("Policy: BLOCK")).toBeInTheDocument();
    expect(screen.getAllByText("(Lines 12-24)")).toHaveLength(2);
  });

  it("renders status history and audit trail when log events exist", async () => {
    auditLogFindManyMock.mockResolvedValue([
      {
        id: "audit-1",
        action: "finding.patch",
        resource: "finding:finding-1",
        decision: "ALLOW",
        metadata: { triageStatus: "RESOLVED", note: "False positive verified" },
        timestamp: new Date("2026-11-10T12:00:00Z"),
        user: { name: "Alice Security", email: "alice@example.com" },
      },
    ]);

    await renderPage();

    expect(screen.getByText("Status History & Audit Trail")).toBeInTheDocument();
    expect(screen.getByText("Status:")).toBeInTheDocument();
    expect(screen.getByText("RESOLVED")).toBeInTheDocument();
    expect(screen.getByText(/False positive verified/)).toBeInTheDocument();
    expect(screen.getByText(/by Alice Security/)).toBeInTheDocument();
  });

  it("masks secret values server-side across explanation, remediation, notes, and audit metadata (#2599)", async () => {
    const rawSecret = "sk-ant-api03-abcdef1234567890abcdef12345678901234";
    const ghToken = "ghp_1234567890abcdef1234567890abcdef1234";
    findFirstMock.mockResolvedValue({
      ...baseFinding,
      codeSnippet: `const apiKey = "${rawSecret}";`,
      explanation: `Leaked Anthropic token ${rawSecret} in source`,
      remediation: `Revoke ${ghToken} and use env var`,
    });
    findUniqueMock.mockResolvedValue({
      status: "OPEN",
      note: `Exposed token ${ghToken}`,
    });
    auditLogFindManyMock.mockResolvedValue([
      {
        id: "audit-sec",
        action: "finding.patch",
        resource: "finding:finding-1",
        decision: "ALLOW",
        metadata: { triageStatus: "OPEN", note: `Reviewed ${ghToken}` },
        timestamp: new Date("2026-11-10T12:00:00Z"),
        user: { name: "Alice Security", email: "alice@example.com" },
      },
    ]);

    await renderPage();

    expect(document.body.textContent).not.toContain(rawSecret);
    expect(document.body.textContent).not.toContain(ghToken);
    expect(screen.getByTestId("finding-actions").dataset.note).not.toContain(ghToken);
    expect(screen.getByTestId("finding-actions").dataset.note).toContain("REDACTED");
    expect(screen.getByTestId("streaming-explanation").textContent).not.toContain(rawSecret);
    expect(screen.getByTestId("remediation-text").textContent).not.toContain(ghToken);
  });

  it("links to the parent scan with commit SHA context when present (#2599)", async () => {
    findFirstMock.mockResolvedValue({
      ...baseFinding,
      scanResultId: "scan-99",
      scanResult: {
        ...baseFinding.scanResult,
        id: "scan-99",
        headSha: "deadbeef123456",
      },
    });

    await renderPage();

    const scanLink = screen.getByTestId("finding-scan-link");
    expect(scanLink).toHaveAttribute("href", "/dashboard/scans/scan-99");
    expect(scanLink).toHaveTextContent("Scan deadbee");
  });

  it("renders Copy Summary button on the finding overview card excluding snippet by default (#2589)", async () => {
    const originalDescriptor = Object.getOwnPropertyDescriptor(navigator, "clipboard");
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText },
    });

    try {
      await renderPage();

      const copyBtn = screen.getByRole("button", {
        name: "Copy summary for SQL Injection in src/api/users.ts",
      });
      fireEvent.click(copyBtn);

      await waitFor(() => {
        const statusEl = screen.getByTestId("copy-finding-summary-status");
        expect(statusEl).toHaveAttribute("role", "status");
        expect(statusEl).toHaveAttribute("aria-live", "polite");
        expect(statusEl).toHaveTextContent("Finding summary copied to clipboard.");
      });

      const copiedText = writeText.mock.calls[0]?.[0] as string;
      expect(copiedText).toContain("Policy: SQL Injection");
      expect(copiedText).toContain("File: src/api/users.ts");
      expect(copiedText).toContain("Severity: CRITICAL");
      expect(copiedText).toContain("Remediation: Use parameterized queries.");
      expect(copiedText).not.toContain("db.query(sql + id)");
    } finally {
      if (originalDescriptor) {
        Object.defineProperty(navigator, "clipboard", originalDescriptor);
      } else {
        delete (navigator as { clipboard?: unknown }).clipboard;
      }
    }
  });
});
