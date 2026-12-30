import { beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";

const { authMock, canMock, resolveUserWithOrgRoleMock, prismaMock } = vi.hoisted(() => ({
  authMock: vi.fn(),
  canMock: vi.fn(),
  resolveUserWithOrgRoleMock: vi.fn(),
  prismaMock: {
    findingTriage: { findMany: vi.fn() },
    finding: { findMany: vi.fn() },
    suppressionRule: { findMany: vi.fn(), create: vi.fn() },
    auditLog: { findMany: vi.fn(), create: vi.fn() },
  },
}));

vi.mock("@/auth", () => ({ auth: authMock }));
vi.mock("@/lib/auth/permissions", () => ({ can: canMock }));
vi.mock("@/lib/auth/org-role", () => ({ resolveUserWithOrgRole: resolveUserWithOrgRoleMock }));
vi.mock("@/lib/prisma", () => ({ default: prismaMock }));

import {
  confirmDismissalPatternSuggestion,
  listDismissalPatternSuggestions,
  rejectDismissalPatternSuggestion,
} from "./pattern-suggestion-service";
import { GET, POST } from "@/app/api/triage/pattern-suggestions/route";

describe("Dismissal pattern suggestion service & API (#3264)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    canMock.mockReturnValue(true);
    resolveUserWithOrgRoleMock.mockImplementation(async (u) => ({
      ...u,
      orgRole: "ADMIN",
    }));
  });

  it("lists recurring patterns from DB, applies confirmation auditably, and suppresses future suggestions after rejection", async () => {
    const triages = [
      {
        repositoryId: "repo-1",
        fingerprint: "fp-1",
        status: "DISMISSED",
        dismissalReason: "FALSE_POSITIVE",
        dismissedAt: new Date("2026-12-20T10:00:00.000Z"),
        dismissedById: "dev-1",
        repository: { fullName: "org/app" },
      },
      {
        repositoryId: "repo-1",
        fingerprint: "fp-2",
        status: "DISMISSED",
        dismissalReason: "FALSE_POSITIVE",
        dismissedAt: new Date("2026-12-21T10:00:00.000Z"),
        dismissedById: "dev-2",
        repository: { fullName: "org/app" },
      },
      {
        repositoryId: "repo-1",
        fingerprint: "fp-3",
        status: "DISMISSED",
        dismissalReason: "FALSE_POSITIVE",
        dismissedAt: new Date("2026-12-22T10:00:00.000Z"),
        dismissedById: "dev-1",
        repository: { fullName: "org/app" },
      },
    ];

    const findings = [
      {
        type: "Secret",
        severity: "MEDIUM",
        fileLocation: "tests/auth/login.test.ts",
        codeSnippet: 'const fakeToken = "mock_1";',
        explanation: "Mock token",
        cwe: "CWE-798",
        complianceTags: ["RULE:SEC_TEST_SECRET"],
        fingerprint: "fp-1",
        scanResult: { pullRequest: { repositoryId: "repo-1" } },
      },
      {
        type: "Secret",
        severity: "MEDIUM",
        fileLocation: "tests/billing/stripe.test.ts",
        codeSnippet: 'const dummyToken = "mock_2";',
        explanation: "Mock token",
        cwe: "CWE-798",
        complianceTags: ["RULE:SEC_TEST_SECRET"],
        fingerprint: "fp-2",
        scanResult: { pullRequest: { repositoryId: "repo-1" } },
      },
      {
        type: "Secret",
        severity: "MEDIUM",
        fileLocation: "tests/users/profile.test.ts",
        codeSnippet: 'const sampleKey = "mock_3";',
        explanation: "Mock token",
        cwe: "CWE-798",
        complianceTags: ["RULE:SEC_TEST_SECRET"],
        fingerprint: "fp-3",
        scanResult: { pullRequest: { repositoryId: "repo-1" } },
      },
    ];

    prismaMock.findingTriage.findMany.mockResolvedValue(triages);
    prismaMock.finding.findMany.mockResolvedValue(findings);
    prismaMock.suppressionRule.findMany.mockResolvedValue([]);
    prismaMock.auditLog.findMany.mockResolvedValue([]);

    const suggestions = await listDismissalPatternSuggestions({
      userId: "admin-1",
      prismaClient: prismaMock,
    });
    expect(suggestions).toHaveLength(1);
    const sig = suggestions[0]!.signature;

    // Maintainer confirmation writes both SuppressionRule and AuditLog
    prismaMock.suppressionRule.create.mockResolvedValueOnce({
      id: "sup-rule-1",
      name: "Suppress SEC_TEST_SECRET",
      scope: "SELECTED",
      repositoryIds: ["repo-1"],
    });
    prismaMock.auditLog.create.mockResolvedValueOnce({ id: "audit-1" });

    const confirmed = await confirmDismissalPatternSuggestion({
      signature: sig,
      ruleKey: suggestions[0]!.ruleKey,
      matchCategory: suggestions[0]!.matchCategory,
      matchPolicy: suggestions[0]!.matchPolicy,
      pathGlob: suggestions[0]!.pathPattern,
      mode: "SUPPRESS",
      scope: "SELECTED",
      repositoryIds: ["repo-1"],
      highestSeverity: "MEDIUM",
      reason: "Test directory uses synthetic mock tokens only",
      ttlDays: 60,
      maintainerId: "admin-1",
      prismaClient: prismaMock,
    });

    expect(confirmed.ok).toBe(true);
    expect(prismaMock.suppressionRule.create).toHaveBeenCalledTimes(1);
    expect(prismaMock.auditLog.create).toHaveBeenCalledWith(
      expect.objectContaining({
        data: expect.objectContaining({
          action: "DISMISSAL_PATTERN_SUGGESTION_APPROVE",
          resource: sig,
        }),
      }),
    );

    // Rejecting writes DISMISSAL_PATTERN_SUGGESTION_REJECT audit log and stops reappearing
    await rejectDismissalPatternSuggestion({
      signature: sig,
      maintainerId: "admin-1",
      prismaClient: prismaMock,
    });

    prismaMock.auditLog.findMany.mockResolvedValueOnce([
      { resource: sig, metadata: { signature: sig } },
    ]);
    const afterReject = await listDismissalPatternSuggestions({
      userId: "admin-1",
      prismaClient: prismaMock,
    });
    expect(afterReject).toEqual([]);
  });

  it("enforces authentication and maintainer RBAC on /api/triage/pattern-suggestions", async () => {
    authMock.mockResolvedValueOnce(null);
    const unauthRes = await GET(new NextRequest("http://localhost/api/triage/pattern-suggestions"));
    expect(unauthRes.status).toBe(401);

    authMock.mockResolvedValue({ user: { id: "viewer-1" } });
    canMock.mockReturnValueOnce(false);
    const forbiddenRes = await POST(
      new NextRequest("http://localhost/api/triage/pattern-suggestions", {
        method: "POST",
        body: JSON.stringify({
          action: "reject",
          signature: "dpsig_0123456789abcdef",
        }),
      }),
    );
    expect(forbiddenRes.status).toBe(403);
  });
});
