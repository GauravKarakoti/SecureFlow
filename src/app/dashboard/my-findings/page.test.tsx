/**
 * @vitest-environment jsdom
 */
import "@testing-library/jest-dom/vitest";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen } from "@testing-library/react";
import MyFindingsPage from "./page";
import * as authModule from "@/auth";
import * as findingsActions from "@/lib/actions/findings";

const mockRedirect = vi.hoisted(() =>
  vi.fn((url: string) => {
    throw new Error(`NEXT_REDIRECT:${url}`);
  }),
);

vi.mock("next/navigation", () => ({
  redirect: (url: string) => mockRedirect(url),
}));

vi.mock("@/auth", () => ({
  auth: vi.fn(),
}));

vi.mock("@/lib/actions/findings", () => ({
  getUserFindings: vi.fn(),
  getUserFindingFilters: vi.fn(),
}));

vi.mock("@/lib/actions/saved-views", () => ({
  getSavedViews: vi.fn().mockResolvedValue([]),
}));

vi.mock("@/lib/auth/org-role", () => ({
  resolveUserWithOrgRole: vi.fn(async (user) => user),
}));

vi.mock("@/lib/triage/approval-workflow", () => ({
  listDismissalApprovalRequests: vi.fn().mockResolvedValue({
    requests: [],
    policy: { enabled: false },
  }),
}));

vi.mock("@/app/dashboard/findings/findings-client", () => ({
  default: ({ findings }: { findings: Array<{ id: string; severity: string; type: string }> }) => (
    <div data-testid="my-findings-client">
      {findings.map((f) => (
        <div key={f.id} data-testid="my-finding-row">
          {f.severity}:{f.type}
        </div>
      ))}
    </div>
  ),
}));

describe("My Findings Page (/dashboard/my-findings) (#3204)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("redirects unauthenticated callers to sign in", async () => {
    vi.mocked(authModule.auth).mockResolvedValue(null as any);

    await expect(MyFindingsPage({ searchParams: Promise.resolve({}) })).rejects.toThrow(
      "NEXT_REDIRECT:/api/auth/signin",
    );
  });

  it("queries OPEN findings assigned to the current user sorted by severity", async () => {
    vi.mocked(authModule.auth).mockResolvedValue({ user: { id: "user-123" } } as any);
    vi.mocked(findingsActions.getUserFindingFilters).mockResolvedValue({
      severities: ["CRITICAL", "HIGH"],
      types: ["SECRET"],
      repositories: [],
    });
    vi.mocked(findingsActions.getUserFindings).mockResolvedValue({
      findings: [
        { id: "f-1", severity: "CRITICAL", type: "SECRET", fileLocation: "a.ts" } as any,
        { id: "f-2", severity: "MEDIUM", type: "MISCONFIG", fileLocation: "b.ts" } as any,
      ],
      stats: { criticalSecrets: 1, vulnerabilities: 0, misconfigs: 1, other: 0 },
      total: 2,
      page: 1,
      pageSize: 20,
      totalPages: 1,
    });

    const el = await MyFindingsPage({
      searchParams: Promise.resolve({ sort: "oldest", status: "DISMISSED" }),
    });
    render(el);

    expect(findingsActions.getUserFindings).toHaveBeenCalledWith(
      expect.objectContaining({
        assignee: "me",
        status: ["OPEN"],
        sort: "severity",
      }),
    );
    expect(screen.getByTestId("my-findings-count")).toHaveTextContent("2 open");
    const rows = screen.getAllByTestId("my-finding-row");
    expect(rows.map((r) => r.textContent)).toEqual(["CRITICAL:SECRET", "MEDIUM:MISCONFIG"]);
  });
});
