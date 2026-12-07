import { describe, it, expect, vi, beforeEach } from "vitest";
import { NextRequest } from "next/server";

const { authMock, setFindingStatusesMock, auditLogCreateMock } = vi.hoisted(() => ({
  authMock: vi.fn(),
  setFindingStatusesMock: vi.fn(),
  auditLogCreateMock: vi.fn().mockResolvedValue({ id: "aud-bulk-1" }),
}));

vi.mock("@/auth", () => ({
  auth: authMock,
}));

vi.mock("@/lib/prisma", () => ({
  default: {
    auditLog: {
      create: auditLogCreateMock,
    },
  },
}));

vi.mock("@/lib/actions/triage", () => ({
  setFindingStatuses: setFindingStatusesMock,
}));

vi.mock("@/lib/idempotency/idempotency-store", () => ({
  withIdempotencyResponse: async (
    _req: NextRequest,
    _opts: unknown,
    handler: () => Promise<{ status: number; body: unknown }>,
  ) => {
    const res = await handler();
    return new Response(JSON.stringify(res.body), {
      status: res.status,
      headers: { "Content-Type": "application/json" },
    });
  },
}));

import { POST } from "./route";

describe("POST /api/findings/bulk-dismiss (#2549)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("returns 401 when unauthenticated", async () => {
    authMock.mockResolvedValueOnce(null);

    const req = new NextRequest("http://localhost:3000/api/findings/bulk-dismiss", {
      method: "POST",
      body: JSON.stringify({
        items: [{ repositoryId: "repo-1", fingerprint: "fp-1" }],
        status: "IGNORED",
      }),
    });

    const res = await POST(req);
    expect(res.status).toBe(401);
    expect(setFindingStatusesMock).not.toHaveBeenCalled();
    expect(auditLogCreateMock).not.toHaveBeenCalled();
  });

  it("returns 403 when the server denies permission for the user's role or repo", async () => {
    authMock.mockResolvedValueOnce({ user: { id: "viewer-1", role: "VIEWER" } });
    setFindingStatusesMock.mockResolvedValueOnce({
      ok: false,
      error: "Permission denied: your role does not allow triaging findings",
    });

    const req = new NextRequest("http://localhost:3000/api/findings/bulk-dismiss", {
      method: "POST",
      body: JSON.stringify({
        items: [{ repositoryId: "repo-1", fingerprint: "fp-1" }],
        status: "IGNORED",
      }),
    });

    const res = await POST(req);
    expect(res.status).toBe(403);
    expect(auditLogCreateMock).not.toHaveBeenCalled();
  });

  it("returns 404 when none of the selected findings belong to the user", async () => {
    authMock.mockResolvedValueOnce({ user: { id: "user-1" } });
    setFindingStatusesMock.mockResolvedValueOnce({
      ok: false,
      error: "Repository not found",
      updatedCount: 0,
      skippedCount: 2,
    });

    const req = new NextRequest("http://localhost:3000/api/findings/bulk-dismiss", {
      method: "POST",
      body: JSON.stringify({
        items: [
          { repositoryId: "other-repo", fingerprint: "fp-1" },
          { repositoryId: "other-repo", fingerprint: "fp-2" },
        ],
        status: "FALSE_POSITIVE",
      }),
    });

    const res = await POST(req);
    expect(res.status).toBe(404);
    expect(auditLogCreateMock).not.toHaveBeenCalled();
  });

  it("records a BULK_FINDING_TRIAGE Vault Log entry with affectedCount when findings are updated", async () => {
    authMock.mockResolvedValueOnce({ user: { id: "user-1" } });
    setFindingStatusesMock.mockResolvedValueOnce({
      ok: true,
      updatedCount: 2,
      skippedCount: 1,
      warning: "Updated 2 finding(s). Skipped 1 finding(s) in repositories you cannot access.",
    });

    const req = new NextRequest("http://localhost:3000/api/findings/bulk-dismiss", {
      method: "POST",
      body: JSON.stringify({
        items: [
          { repositoryId: "repo-own", fingerprint: "fp-1" },
          { repositoryId: "repo-own", fingerprint: "fp-2" },
          { repositoryId: "repo-other", fingerprint: "fp-3" },
        ],
        status: "FALSE_POSITIVE",
      }),
    });

    const res = await POST(req);
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.updatedCount).toBe(2);
    expect(body.skippedCount).toBe(1);

    expect(auditLogCreateMock).toHaveBeenCalledTimes(1);
    expect(auditLogCreateMock).toHaveBeenCalledWith(
      expect.objectContaining({
        data: expect.objectContaining({
          userId: "user-1",
          action: "BULK_FINDING_TRIAGE",
          resource: "findings:2",
          decision: "FALSE_POSITIVE",
          metadata: expect.objectContaining({
            bulk: true,
            affectedCount: 2,
            skippedCount: 1,
          }),
        }),
      }),
    );
  });
});
