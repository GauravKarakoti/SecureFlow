import { describe, it, expect, vi, beforeEach } from "vitest";
import { NextRequest } from "next/server";
import { REDACTION_PLACEHOLDER } from "@/lib/armor/secret-masking";

const {
  authenticateUserOrTokenMock,
  resolveUserWithOrgRoleMock,
  canMock,
  pullRequestFindFirstMock,
  getUserTriageMock,
} = vi.hoisted(() => ({
  authenticateUserOrTokenMock: vi.fn(),
  resolveUserWithOrgRoleMock: vi.fn(),
  canMock: vi.fn(),
  pullRequestFindFirstMock: vi.fn(),
  getUserTriageMock: vi.fn(),
}));

vi.mock("@/lib/auth/api-token", () => ({
  authenticateUserOrToken: authenticateUserOrTokenMock,
}));

vi.mock("@/lib/auth/org-role", () => ({
  resolveUserWithOrgRole: resolveUserWithOrgRoleMock,
}));

vi.mock("@/lib/auth/permissions", () => ({
  can: canMock,
}));

vi.mock("@/lib/prisma", () => ({
  default: {
    pullRequest: {
      findFirst: pullRequestFindFirstMock,
    },
  },
}));

vi.mock("@/lib/triage/queries", () => ({
  getUserTriage: getUserTriageMock,
  triageKey: (repoId: string, fp: string) => `${repoId}:${fp}`,
}));

import { GET } from "./route";

describe("GET /api/pull-requests/[id]/report (#2654)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    resolveUserWithOrgRoleMock.mockResolvedValue({ id: "user-1", email: "alice@acme.dev" });
    canMock.mockReturnValue(true);
    getUserTriageMock.mockResolvedValue({
      suppressedFingerprints: [],
      byKey: new Map([
        [
          "repo-1:fp-1",
          {
            status: "FALSE_POSITIVE",
            dismissalReason: "Rotated immediately",
            note: "Confirmed test key",
            expiresAt: null,
          },
        ],
      ]),
      truncated: false,
    });
  });

  function makeReq(id: string = "pr-1") {
    return new NextRequest(`http://localhost:9002/api/pull-requests/${id}/report`, {
      method: "GET",
    });
  }

  it("returns 401 when unauthenticated", async () => {
    authenticateUserOrTokenMock.mockResolvedValueOnce({
      ok: false,
      status: 401,
      error: "UNAUTHORIZED",
      message: "Unauthorized",
    });

    const res = await GET(makeReq("pr-1"), { params: Promise.resolve({ id: "pr-1" }) });
    expect(res.status).toBe(401);
  });

  it("returns 403 when token lacks reports:read scope", async () => {
    authenticateUserOrTokenMock.mockResolvedValueOnce({
      ok: false,
      status: 403,
      error: "INSUFFICIENT_SCOPE",
      message: "API token lacks required scope: reports:read",
    });

    const res = await GET(makeReq("pr-1"), { params: Promise.resolve({ id: "pr-1" }) });
    expect(res.status).toBe(403);
  });

  it("returns 403 when RBAC denies reports:read or findings:read", async () => {
    authenticateUserOrTokenMock.mockResolvedValueOnce({
      ok: true,
      userId: "user-1",
      authType: "session",
      user: { id: "user-1" },
    });
    canMock.mockReturnValue(false);

    const res = await GET(makeReq("pr-1"), { params: Promise.resolve({ id: "pr-1" }) });
    expect(res.status).toBe(403);
    expect(pullRequestFindFirstMock).not.toHaveBeenCalled();
  });

  it("returns 404 when PR does not exist or belongs to another user", async () => {
    authenticateUserOrTokenMock.mockResolvedValueOnce({
      ok: true,
      userId: "user-1",
      authType: "session",
      user: { id: "user-1" },
    });
    pullRequestFindFirstMock.mockResolvedValueOnce(null);

    const res = await GET(makeReq("pr-other"), { params: Promise.resolve({ id: "pr-other" }) });
    expect(res.status).toBe(404);
    expect(pullRequestFindFirstMock).toHaveBeenCalledWith(
      expect.objectContaining({
        where: {
          id: "pr-other",
          repository: { userId: "user-1" },
        },
      }),
    );
  });

  it("returns a masked PDF attachment for an authorized user", async () => {
    const rawSecret = ["ghp", "1234567890abcdef1234567890abcdef1234"].join("_");
    authenticateUserOrTokenMock.mockResolvedValueOnce({
      ok: true,
      userId: "user-1",
      authType: "session",
      user: { id: "user-1", email: "alice@acme.dev" },
    });

    pullRequestFindFirstMock.mockResolvedValueOnce({
      id: "pr-1",
      prNumber: 42,
      title: "Fix Stripe webhook verification",
      state: "OPEN",
      status: "BLOCKED",
      authorLogin: "alice",
      createdAt: new Date("2026-12-01T10:00:00Z"),
      repository: {
        id: "repo-1",
        fullName: "acme/api",
      },
      scans: [
        {
          id: "scan-1",
          headSha: "deadbeef1234",
          riskScore: 75,
          policyDecision: "BLOCK",
          createdAt: new Date("2026-12-02T10:00:00Z"),
          gateConfig: {},
          findings: [
            {
              id: "f-1",
              type: "SECRET",
              severity: "CRITICAL",
              fileLocation: "src/stripe.ts",
              lineStart: 10,
              lineEnd: 10,
              codeSnippet: `const stripeKey = "${rawSecret}";`,
              explanation: `Hardcoded Stripe key ${rawSecret}`,
              remediation: "Move key to environment variable.",
              cwe: "CWE-798",
              fingerprint: "fp-1",
              suppressionStatus: null,
            },
          ],
        },
      ],
    });

    const res = await GET(makeReq("pr-1"), { params: Promise.resolve({ id: "pr-1" }) });
    expect(res.status).toBe(200);
    expect(res.headers.get("Content-Type")).toBe("application/pdf");
    expect(res.headers.get("Content-Disposition")).toMatch(
      /^attachment; filename="secureflow-acme-api-pr-42-report-\d{4}-\d{2}-\d{2}\.pdf"$/,
    );
    expect(res.headers.get("Cache-Control")).toBe("no-store");

    const bytes = Buffer.from(await res.arrayBuffer());
    const rawPdf = bytes.toString("latin1");
    expect(rawPdf.startsWith("%PDF-1.4\n")).toBe(true);
    expect(rawPdf.endsWith("%%EOF\n")).toBe(true);
    expect(rawPdf).toContain("Summary");
    expect(rawPdf).toContain("Decisions");
    expect(rawPdf).toContain("Findings by Severity");
    expect(rawPdf).toContain(REDACTION_PLACEHOLDER);
    expect(rawPdf).not.toContain(rawSecret);
  });
});
