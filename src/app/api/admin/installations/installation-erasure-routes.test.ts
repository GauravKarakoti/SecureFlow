import { NextRequest } from "next/server";
import { beforeEach, describe, expect, it, vi } from "vitest";

const { authMock, exportInstallationArchiveMock, eraseInstallationDataMock } = vi.hoisted(() => ({
  authMock: vi.fn(),
  exportInstallationArchiveMock: vi.fn(),
  eraseInstallationDataMock: vi.fn(),
}));

vi.mock("@/auth", () => ({
  auth: authMock,
}));

vi.mock("@/lib/auth/org-role", () => ({
  resolveUserWithOrgRole: vi.fn(async (user: unknown) => user),
}));

vi.mock("@/lib/middleware/rate-limit", () => ({
  withRateLimit: (fn: unknown) => fn,
}));

vi.mock("@/lib/privacy/installation-erasure", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/privacy/installation-erasure")>();
  return {
    ...actual,
    exportInstallationArchive: exportInstallationArchiveMock,
    eraseInstallationData: eraseInstallationDataMock,
  };
});

import { POST as exportPost } from "./[installationId]/export/route";
import { POST as erasePost } from "./[installationId]/erase/route";
import { InstallationConfirmationError } from "@/lib/privacy/installation-erasure";

describe("Admin installation export & erasure API routes (#3269)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("rejects unauthenticated and non-admin requests with 401 and 403", async () => {
    authMock.mockResolvedValue(null);
    const reqUnauth = new NextRequest(
      "http://localhost:3000/api/admin/installations/inst-1/export",
      {
        method: "POST",
        body: JSON.stringify({ confirmation: "EXPORT inst-1" }),
      },
    );
    expect(
      (await exportPost(reqUnauth, { params: Promise.resolve({ installationId: "inst-1" }) }))
        .status,
    ).toBe(401);

    authMock.mockResolvedValue({ user: { id: "user-1", roles: ["VIEWER"] } });
    const reqViewer = new NextRequest(
      "http://localhost:3000/api/admin/installations/inst-1/erase",
      {
        method: "POST",
        body: JSON.stringify({ confirmation: "ERASE inst-1" }),
      },
    );
    expect(
      (await erasePost(reqViewer, { params: Promise.resolve({ installationId: "inst-1" }) }))
        .status,
    ).toBe(403);
  });

  it("returns 400 when confirmation does not match and 200 for valid admin export & erase", async () => {
    authMock.mockResolvedValue({ user: { id: "admin-1", roles: ["ADMIN"] } });
    exportInstallationArchiveMock.mockRejectedValueOnce(
      new InstallationConfirmationError('Export confirmation mismatch. Type "EXPORT inst-1"'),
    );

    const badExportReq = new NextRequest(
      "http://localhost:3000/api/admin/installations/inst-1/export",
      {
        method: "POST",
        body: JSON.stringify({ confirmation: "WRONG" }),
      },
    );
    const badRes = await exportPost(badExportReq, {
      params: Promise.resolve({ installationId: "inst-1" }),
    });
    expect(badRes.status).toBe(400);

    exportInstallationArchiveMock.mockResolvedValueOnce({
      schemaVersion: "1.0.0",
      exportedAt: "2026-12-29T10:00:00.000Z",
      installationId: "inst-1",
      exportedByUserId: "admin-1",
      summaryCounts: { repositories: 1 },
      manifest: {
        algorithm: "sha256",
        sections: [],
        archiveSha256: "a".repeat(64),
      },
    });

    const okExportReq = new NextRequest(
      "http://localhost:3000/api/admin/installations/inst-1/export",
      {
        method: "POST",
        body: JSON.stringify({ confirmation: "EXPORT inst-1" }),
      },
    );
    const okExportRes = await exportPost(okExportReq, {
      params: Promise.resolve({ installationId: "inst-1" }),
    });
    expect(okExportRes.status).toBe(200);
    expect(okExportRes.headers.get("Content-Disposition")).toContain(
      "secureflow-installation-inst-1-export-2026-12-29.json",
    );
    expect(okExportRes.headers.get("X-Export-Archive-Sha256")).toBe("a".repeat(64));

    eraseInstallationDataMock.mockResolvedValueOnce({
      schemaVersion: "1.0.0",
      receiptId: "erase-1234567890abcdef",
      installationId: "inst-1",
      deletedAt: "2026-12-29T11:00:00.000Z",
      countsByCategory: { repositories: 1 },
      totalErased: 1,
      nonErasableCategories: [],
      contentSha256: "b".repeat(64),
      signatureAlgorithm: "hmac-sha256",
      keyId: "hmac-sha256-v1",
      signature: "sig-hex",
    });

    const okEraseReq = new NextRequest(
      "http://localhost:3000/api/admin/installations/inst-1/erase",
      {
        method: "POST",
        body: JSON.stringify({ confirmation: "ERASE inst-1" }),
      },
    );
    const okEraseRes = await erasePost(okEraseReq, {
      params: Promise.resolve({ installationId: "inst-1" }),
    });
    expect(okEraseRes.status).toBe(200);
    expect(okEraseRes.headers.get("X-Erasure-Receipt-Id")).toBe("erase-1234567890abcdef");
    expect(okEraseRes.headers.get("X-Erasure-Signature")).toBe("sig-hex");
    const eraseJson = await okEraseRes.json();
    expect(eraseJson.erased).toBe(true);
    expect(eraseJson.receipt.receiptId).toBe("erase-1234567890abcdef");
  });
});
