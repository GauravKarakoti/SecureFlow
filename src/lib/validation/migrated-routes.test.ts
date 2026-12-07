import { beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";

const {
  mockAuth,
  mockAuthenticateUserOrToken,
  mockPrisma,
  mockCreateApiToken,
  mockGetApiTokens,
  mockEnqueueScan,
  mockLoadOwnedRepository,
  mockLoadActivePolicies,
  mockSetFindingStatuses,
  mockFetchEffectiveness,
  mockExportEffectivenessCsv,
  mockDeleteMyAccount,
  mockLandingMetrics,
  mockCompareScans,
} = vi.hoisted(() => ({
  mockAuth: vi.fn(),
  mockAuthenticateUserOrToken: vi.fn(),
  mockPrisma: {
    finding: {
      findMany: vi.fn(async () => []),
      findFirst: vi.fn(async () => null),
      count: vi.fn(async () => 0),
    },
    auditLog: {
      findMany: vi.fn(async () => []),
      count: vi.fn(async () => 0),
    },
    repository: { findFirst: vi.fn(async () => null) },
    pullRequest: { findUnique: vi.fn(async () => null) },
    scanResult: { findUnique: vi.fn(async () => null) },
    user: { update: vi.fn(async () => ({})) },
  },
  mockCreateApiToken: vi.fn(async () => ({ success: true, token: "sft_test" })),
  mockGetApiTokens: vi.fn(async () => []),
  mockEnqueueScan: vi.fn(async () => ({ jobId: "job-1", scanJobId: "sj-1" })),
  mockLoadOwnedRepository: vi.fn(async () => ({ id: "repo-1", fullName: "acme/app" })),
  mockLoadActivePolicies: vi.fn(async () => []),
  mockSetFindingStatuses: vi.fn(async () => ({ ok: true, count: 1 })),
  mockFetchEffectiveness: vi.fn(async () => ({ policies: [], summary: {} })),
  mockExportEffectivenessCsv: vi.fn(() => "policy,tp\n"),
  mockDeleteMyAccount: vi.fn(async () => ({ deleted: true })),
  mockLandingMetrics: vi.fn(async () => ({
    scansTotal: 0,
    prsBlocked: 0,
    prsPassed: 0,
    prsTotal: 0,
    repositoriesTotal: 0,
    findingsByType: { secret: 0, vulnerability: 0, misconfig: 0 },
    scanDurationSeconds: 1,
    databaseLive: true,
    githubThrottlePrimary: 0,
    githubThrottleSecondary: 0,
  })),
  mockCompareScans: vi.fn(),
}));

vi.mock("@/auth", () => ({ auth: mockAuth }));
vi.mock("@/lib/auth/api-token", () => ({
  authenticateUserOrToken: mockAuthenticateUserOrToken,
}));
vi.mock("@/lib/prisma", () => ({ default: mockPrisma }));
vi.mock("@/lib/middleware/rate-limit", () => ({
  TIERS: {
    STANDARD: { limit: 120, windowSeconds: 60, fallbackStrategy: "fail-open" },
    ADMIN: { limit: 30, windowSeconds: 60, fallbackStrategy: "fail-closed" },
  },
  withRateLimit: (fn: (...args: any[]) => unknown) => fn,
  buildRateLimitHeaders: () => ({}),
  secondsUntilReset: () => 60,
}));
vi.mock("@/lib/redis", () => ({
  checkRateLimitDetailed: vi.fn(async () => ({
    allowed: true,
    remaining: 10,
    resetAt: Date.now() + 60000,
  })),
}));
vi.mock("@/lib/actions/settings", () => ({
  createApiToken: mockCreateApiToken,
  getApiTokens: mockGetApiTokens,
}));
vi.mock("@/lib/idempotency/idempotency-store", () => ({
  IDEMPOTENCY_KEY_HEADER: "idempotency-key",
  withIdempotencyResponse: async (
    _req: unknown,
    _opts: unknown,
    exec: () => Promise<{ status: number; body: unknown }>,
  ) => {
    const out = await exec();
    return new Response(JSON.stringify(out.body), {
      status: out.status,
      headers: { "content-type": "application/json" },
    });
  },
}));
vi.mock("@/lib/queue/scanQueue", () => ({ enqueueScan: mockEnqueueScan }));
vi.mock("@/lib/findings/scan-authorization", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/findings/scan-authorization")>();
  return {
    ...actual,
    loadOwnedRepository: mockLoadOwnedRepository,
    loadActivePoliciesForUser: mockLoadActivePolicies,
    buildScanJobData: vi.fn(() => ({})),
  };
});
vi.mock("@/lib/actions/triage", () => ({ setFindingStatuses: mockSetFindingStatuses }));
vi.mock("@/lib/suppression-rules/scope-guard", () => ({
  evaluateBulkDismissalBlastRadius: vi.fn(() => ({
    allowed: true,
    violations: [],
    blastRadius: {},
  })),
}));
vi.mock("@/lib/actions/finding-issues", () => ({
  getFindingIssuePrefill: vi.fn(async () => ({ ok: true, prefill: {} })),
  createIssueForFinding: vi.fn(async () => ({
    ok: true,
    issueUrl: "https://github.com/acme/repo/issues/1",
  })),
}));
vi.mock("@/lib/policies/effectiveness", () => ({
  fetchPolicyEffectivenessData: mockFetchEffectiveness,
  exportPolicyMetricsToCSV: mockExportEffectivenessCsv,
}));
vi.mock("@/lib/triage/precision-scorer", () => ({
  scoreRulePrecision: vi.fn(() => ({})),
}));
vi.mock("@/lib/privacy/account-privacy", () => ({
  AccountDeletionConfirmationError: class extends Error {},
  deleteMyAccount: mockDeleteMyAccount,
}));
vi.mock("@/lib/metrics/landing-stats", () => ({
  getDetailedLandingMetrics: mockLandingMetrics,
}));
vi.mock("@/lib/scans/comparison", () => ({
  compareScans: mockCompareScans,
}));
vi.mock("@/lib/badge", () => ({
  generateBadgeSvg: (state: string) => `<svg>${state}</svg>`,
}));

import { GET as findingsGet, POST as findingsPost } from "@/app/api/findings/route";
import { GET as findingByIdGet, PATCH as findingByIdPatch } from "@/app/api/findings/[id]/route";
import {
  GET as findingIssueGet,
  POST as findingIssuePost,
} from "@/app/api/findings/[id]/issue/route";
import { POST as bulkDismissPost } from "@/app/api/findings/bulk-dismiss/route";
import { POST as tokensPost } from "@/app/api/tokens/route";
import { GET as scansCompareGet } from "@/app/api/scans/compare/route";
import { POST as localePost } from "@/app/api/preferences/locale/route";
import { GET as effectivenessGet } from "@/app/api/policies/effectiveness/route";
import { GET as effectivenessExportGet } from "@/app/api/policies/effectiveness/export/route";
import { GET as auditGet } from "@/app/api/audit/route";
import { GET as complianceExportGet } from "@/app/api/compliance/export/route";
import { GET as badgeGet } from "@/app/api/badge/[owner]/[repo]/route";
import { GET as landingMetricsGet } from "@/app/api/metrics/landing/route";
import { DELETE as privacyAccountDelete } from "@/app/api/privacy/account/route";

async function expectStandard400(res: Response, expectedLocation?: "body" | "query" | "params") {
  expect(res.status).toBe(400);
  const json = await res.json();
  expect(json.success).toBe(false);
  expect(json.error).toBe("BAD_REQUEST");
  expect(typeof json.message).toBe("string");
  expect(Array.isArray(json.details)).toBe(true);
  expect(json.details.length).toBeGreaterThan(0);
  if (expectedLocation) {
    expect(json.details.some((d: { location: string }) => d.location === expectedLocation)).toBe(
      true,
    );
  }
  return json;
}

describe("Public API routes unified schema validation (#2546)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockAuth.mockResolvedValue({ user: { id: "user-1", roles: ["USER"] } });
    mockAuthenticateUserOrToken.mockResolvedValue({ ok: true, userId: "user-1" });
  });

  it("GET /api/findings accepts valid filters and rejects invalid severity or unknown query fields", async () => {
    const okRes = await findingsGet(
      new NextRequest("http://localhost:9002/api/findings?limit=10&severity=HIGH"),
    );
    expect(okRes.status).toBe(200);

    const badRes = await findingsGet(
      new NextRequest("http://localhost:9002/api/findings?severity=BOGUS&unknownParam=1"),
    );
    const body = await expectStandard400(badRes, "query");
    expect(body.details.some((d: { code: string }) => d.code === "unrecognized_keys")).toBe(true);
  });

  it("POST /api/findings accepts valid scan payload and returns standard 400 on invalid fields", async () => {
    const okRes = await findingsPost(
      new NextRequest("http://localhost:9002/api/findings", {
        method: "POST",
        body: JSON.stringify({
          repositoryId: "repo-1",
          installationId: 123,
          prNumber: 7,
          headSha: "abc1234",
        }),
      }),
    );
    expect(okRes.status).toBe(202);

    const badRes = await findingsPost(
      new NextRequest("http://localhost:9002/api/findings", {
        method: "POST",
        body: JSON.stringify({ repositoryId: "" }),
      }),
    );
    await expectStandard400(badRes, "body");
  });

  it("GET/PATCH /api/findings/[id] validate id param, patch body, and reject unknown body keys", async () => {
    const badParamRes = await findingByIdGet(
      new NextRequest("http://localhost:9002/api/findings/bad%20id"),
      { params: Promise.resolve({ id: "invalid id!" }) },
    );
    await expectStandard400(badParamRes, "params");

    const badBodyRes = await findingByIdPatch(
      new NextRequest("http://localhost:9002/api/findings/finding-1", {
        method: "PATCH",
        body: JSON.stringify({ triageStatus: "RESOLVED", unknownField: "x" }),
      }),
      { params: Promise.resolve({ id: "finding-1" }) },
    );
    const body = await expectStandard400(badBodyRes, "body");
    expect(body.details[0].code).toBe("unrecognized_keys");
  });

  it("GET/POST /api/findings/[id]/issue accept valid empty or titled body and reject invalid/unknown keys", async () => {
    const okGet = await findingIssueGet(
      new NextRequest("http://localhost:9002/api/findings/f-1/issue"),
      { params: Promise.resolve({ id: "f-1" }) },
    );
    expect(okGet.status).toBe(200);

    const okPost = await findingIssuePost(
      new NextRequest("http://localhost:9002/api/findings/f-1/issue", {
        method: "POST",
        body: JSON.stringify({ title: "Security issue" }),
      }),
      { params: Promise.resolve({ id: "f-1" }) },
    );
    expect(okPost.status).toBe(201);

    const badPost = await findingIssuePost(
      new NextRequest("http://localhost:9002/api/findings/f-1/issue", {
        method: "POST",
        body: JSON.stringify({ title: "", unexpectedKey: 123 }),
      }),
      { params: Promise.resolve({ id: "f-1" }) },
    );
    await expectStandard400(badPost, "body");
  });

  it("POST /api/findings/bulk-dismiss validates targets and rejects empty items or unknown keys", async () => {
    const okRes = await bulkDismissPost(
      new NextRequest("http://localhost:9002/api/findings/bulk-dismiss", {
        method: "POST",
        body: JSON.stringify({
          items: [{ repositoryId: "r-1", fingerprint: "fp-1" }],
          status: "DISMISSED",
        }),
      }),
    );
    expect(okRes.status).toBe(200);

    const badRes = await bulkDismissPost(
      new NextRequest("http://localhost:9002/api/findings/bulk-dismiss", {
        method: "POST",
        body: JSON.stringify({ items: [], extra: true }),
      }),
    );
    await expectStandard400(badRes, "body");
  });

  it("POST /api/tokens validates name/scopes/expiresInDays and rejects unknown fields", async () => {
    const okRes = await tokensPost(
      new NextRequest("http://localhost:9002/api/tokens", {
        method: "POST",
        body: JSON.stringify({ name: "CI Token", scopes: ["findings:read"], expiresInDays: 30 }),
      }),
    );
    expect(okRes.status).toBe(201);

    const badRes = await tokensPost(
      new NextRequest("http://localhost:9002/api/tokens", {
        method: "POST",
        body: JSON.stringify({ name: "", expiresInDays: -5, extraField: "no" }),
      }),
    );
    await expectStandard400(badRes, "body");
  });

  it("GET /api/scans/compare validates query params and rejects unknown params", async () => {
    const badRes = await scansCompareGet(
      new NextRequest("http://localhost:9002/api/scans/compare?pullRequestId=pr-1&extra=1"),
    );
    const body = await expectStandard400(badRes, "query");
    expect(body.details[0].code).toBe("unrecognized_keys");
  });

  it("POST /api/preferences/locale accepts supported locale and rejects unsupported or unknown keys", async () => {
    const badRes = await localePost(
      new NextRequest("http://localhost:9002/api/preferences/locale", {
        method: "POST",
        body: JSON.stringify({ locale: "zz", extra: true }),
      }),
    );
    await expectStandard400(badRes, "body");
  });

  it("GET /api/policies/effectiveness & /export validate days range and reject non-numeric days", async () => {
    const okRes = await effectivenessGet(
      new NextRequest("http://localhost:9002/api/policies/effectiveness?days=30"),
    );
    expect(okRes.status).toBe(200);

    const badJsonRes = await effectivenessGet(
      new NextRequest("http://localhost:9002/api/policies/effectiveness?days=abc"),
    );
    await expectStandard400(badJsonRes, "query");

    const okCsvRes = await effectivenessExportGet(
      new NextRequest("http://localhost:9002/api/policies/effectiveness/export?days=7"),
    );
    expect(okCsvRes.status).toBe(200);

    const badCsvRes = await effectivenessExportGet(
      new NextRequest("http://localhost:9002/api/policies/effectiveness/export?days=999"),
    );
    await expectStandard400(badCsvRes, "query");
  });

  it("GET /api/audit rejects non-numeric limit and unknown query params", async () => {
    const okRes = await auditGet(new NextRequest("http://localhost:9002/api/audit?limit=10"));
    expect(okRes.status).toBe(200);

    const badRes = await auditGet(
      new NextRequest("http://localhost:9002/api/audit?limit=notanumber&extra=1"),
    );
    await expectStandard400(badRes, "query");
  });

  it("GET /api/compliance/export validates format and dates cleanly", async () => {
    const badRes = await complianceExportGet(
      new NextRequest("http://localhost:9002/api/compliance/export?format=xml&from=not-a-date"),
    );
    await expectStandard400(badRes, "query");
  });

  it("GET /api/badge/[owner]/[repo] validates path params and style query param", async () => {
    const okRes = await badgeGet(
      new NextRequest("http://localhost:9002/api/badge/acme/app?style=flat"),
      { params: Promise.resolve({ owner: "acme", repo: "app" }) },
    );
    expect(okRes.status).toBe(200);

    const badRes = await badgeGet(
      new NextRequest("http://localhost:9002/api/badge/acme/app?style=invalid"),
      { params: Promise.resolve({ owner: "bad owner!", repo: "app" }) },
    );
    await expectStandard400(badRes);
  });

  it("GET /api/metrics/landing accepts valid format and rejects invalid/unknown query params", async () => {
    const okRes = await landingMetricsGet(
      new NextRequest("http://localhost:9002/api/metrics/landing?format=prometheus"),
    );
    expect(okRes.status).toBe(200);

    const badRes = await landingMetricsGet(
      new NextRequest("http://localhost:9002/api/metrics/landing?format=csv&extra=1"),
    );
    await expectStandard400(badRes, "query");
  });

  it("DELETE /api/privacy/account accepts valid confirmation and rejects empty or unknown fields", async () => {
    const okRes = await privacyAccountDelete(
      new NextRequest("http://localhost:9002/api/privacy/account", {
        method: "DELETE",
        body: JSON.stringify({ confirmation: "Tokyo" }),
      }),
    );
    expect(okRes.status).toBe(200);

    const badRes = await privacyAccountDelete(
      new NextRequest("http://localhost:9002/api/privacy/account", {
        method: "DELETE",
        body: JSON.stringify({ confirmation: "", extra: true }),
      }),
    );
    await expectStandard400(badRes, "body");
  });
});
