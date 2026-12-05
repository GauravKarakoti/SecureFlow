import { describe, it, expect, vi, beforeEach } from "vitest";
import { NextRequest } from "next/server";

const { authMock, exportUserPrivacyArchiveMock, deleteMyAccountMock, auditCreateMock } = vi.hoisted(
  () => ({
    authMock: vi.fn(),
    exportUserPrivacyArchiveMock: vi.fn(),
    deleteMyAccountMock: vi.fn(),
    auditCreateMock: vi.fn(),
  }),
);

vi.mock("@/auth", () => ({
  auth: authMock,
}));

vi.mock("@/lib/prisma", () => ({
  default: {
    auditLog: { create: auditCreateMock },
  },
}));

vi.mock("@/lib/middleware/rate-limit", () => ({
  withRateLimit: (fn: unknown) => fn,
}));

vi.mock("@/lib/privacy/account-privacy", () => {
  class AccountDeletionConfirmationError extends Error {
    constructor(msg: string) {
      super(msg);
      this.name = "AccountDeletionConfirmationError";
    }
  }
  return {
    exportUserPrivacyArchive: exportUserPrivacyArchiveMock,
    deleteMyAccount: deleteMyAccountMock,
    AccountDeletionConfirmationError,
  };
});

import { GET as exportHandler } from "./export/route";
import { DELETE as deleteAccountHandler } from "./account/route";
import { AccountDeletionConfirmationError } from "@/lib/privacy/account-privacy";

describe("Privacy API Routes (#2409)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("GET /api/privacy/export returns 401 when unauthenticated", async () => {
    authMock.mockResolvedValue(null);
    const req = new NextRequest("http://localhost:9002/api/privacy/export", { method: "GET" });
    const res = await exportHandler(req);
    expect(res.status).toBe(401);
  });

  it("GET /api/privacy/export returns JSON attachment with no-store header", async () => {
    authMock.mockResolvedValue({ user: { id: "user-a" } });
    exportUserPrivacyArchiveMock.mockResolvedValue({
      schemaVersion: "1.0",
      exportedAt: "2026-12-04T12:00:00.000Z",
      userId: "user-a",
      account: { id: "user-a" },
      repositories: [],
      pullRequests: [],
      scanResults: [],
      findings: [],
      policies: { toggles: [], versions: [] },
      auditEntries: [],
      apiTokens: [],
      outboundWebhooks: [],
      savedViews: [],
      findingTriages: [],
      findingNotes: [],
      notifications: [],
      securityDigests: [],
    });

    const req = new NextRequest("http://localhost:9002/api/privacy/export", { method: "GET" });
    const res = await exportHandler(req);

    expect(res.status).toBe(200);
    expect(res.headers.get("Cache-Control")).toBe("no-store");
    expect(res.headers.get("Content-Disposition")).toContain("secureflow-privacy-export-");
    const parsed = JSON.parse(await res.text());
    expect(parsed.userId).toBe("user-a");
    expect(auditCreateMock).toHaveBeenCalledTimes(1);
  });

  it("DELETE /api/privacy/account rejects unauthenticated or mismatched confirmation", async () => {
    authMock.mockResolvedValue(null);
    const unauthReq = new NextRequest("http://localhost:9002/api/privacy/account", {
      method: "DELETE",
      body: JSON.stringify({ confirmation: "alice" }),
    });
    expect((await deleteAccountHandler(unauthReq)).status).toBe(401);

    authMock.mockResolvedValue({ user: { id: "user-a" } });
    deleteMyAccountMock.mockRejectedValue(
      new AccountDeletionConfirmationError('Please type "alice-dev"'),
    );
    const badConfirmReq = new NextRequest("http://localhost:9002/api/privacy/account", {
      method: "DELETE",
      body: JSON.stringify({ confirmation: "wrong" }),
    });
    const res = await deleteAccountHandler(badConfirmReq);
    expect(res.status).toBe(400);
  });

  it("DELETE /api/privacy/account clears session cookies on successful deletion", async () => {
    authMock.mockResolvedValue({ user: { id: "user-a" } });
    deleteMyAccountMock.mockResolvedValue({
      deleted: true,
      alreadyDeleted: false,
      tokensRevoked: 1,
      repositoriesRemoved: 1,
      auditEntriesAnonymized: 2,
      externalOAuthRevoked: true,
      installationDisconnected: true,
    });

    const req = new NextRequest("http://localhost:9002/api/privacy/account", {
      method: "DELETE",
      body: JSON.stringify({ confirmation: "alice-dev" }),
    });
    const res = await deleteAccountHandler(req);
    expect(res.status).toBe(200);
    expect(res.headers.get("Cache-Control")).toBe("no-store");

    const setCookieHeader = res.headers.get("set-cookie") || "";
    expect(setCookieHeader).toContain("authjs.session-token=");
    expect(setCookieHeader).toContain("Max-Age=0");
  });
});
