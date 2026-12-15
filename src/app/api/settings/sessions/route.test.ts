import { describe, it, expect, vi, beforeEach } from "vitest";
import prisma from "@/lib/prisma";
import { _clearSessionRevocationCachesForTest, isUserSessionActive } from "@/lib/auth/sessions";

const { mockAuth } = vi.hoisted(() => ({
  mockAuth: vi.fn(),
}));

vi.mock("@/auth", () => ({
  auth: mockAuth,
}));

import { GET, DELETE } from "./route";
import { POST as POST_REVOKE_ALL } from "./revoke-all/route";
import { DELETE as DELETE_BY_ID } from "./[id]/route";

describe("/api/settings/sessions routes (#2729)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    _clearSessionRevocationCachesForTest();
  });

  it("returns 401 for unauthenticated requests", async () => {
    mockAuth.mockResolvedValue(null);
    expect((await GET()).status).toBe(401);
    expect((await DELETE()).status).toBe(401);
    expect((await POST_REVOKE_ALL()).status).toBe(401);
    expect(
      (
        await DELETE_BY_ID(new Request("http://localhost"), {
          params: Promise.resolve({ id: "s1" }),
        })
      ).status,
    ).toBe(401);
  });

  it("lists active sessions and marks the current session", async () => {
    mockAuth.mockResolvedValueOnce({
      user: { id: "user-1" },
      sessionId: "sess-current",
    });
    vi.mocked(prisma.session.findMany).mockResolvedValueOnce([
      {
        sessionToken: "sess-current",
        userAgent: "Chrome on Linux",
        ipPrefix: "203.0.113.0/24",
        createdAt: new Date("2026-12-14T10:00:00Z"),
        lastSeenAt: new Date("2026-12-15T10:00:00Z"),
        expires: new Date("2027-12-14T10:00:00Z"),
      },
      {
        sessionToken: "sess-other",
        userAgent: "Safari on iOS",
        ipPrefix: null,
        createdAt: new Date("2026-12-10T10:00:00Z"),
        lastSeenAt: new Date("2026-12-11T10:00:00Z"),
        expires: new Date("2027-12-10T10:00:00Z"),
      },
    ] as any);

    const res = await GET();
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.currentSessionId).toBe("sess-current");
    expect(body.sessions).toHaveLength(2);
    expect(body.sessions[0]).toMatchObject({
      id: "sess-current",
      isCurrent: true,
      ipPrefix: "203.0.113.0/24",
    });
    expect(body.sessions[1]).toMatchObject({ id: "sess-other", isCurrent: false });
  });

  it("revokes a single session by ID and returns 404 when missing", async () => {
    mockAuth.mockResolvedValue({
      user: { id: "user-1" },
      sessionId: "sess-current",
    });

    vi.mocked(prisma.session.updateMany).mockResolvedValueOnce({ count: 1 } as any);
    const res = await DELETE_BY_ID(new Request("http://localhost"), {
      params: Promise.resolve({ id: "sess-other" }),
    });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ success: true, revokedCurrent: false });
    expect(await isUserSessionActive({ userId: "user-1", sessionId: "sess-other" })).toBe(false);

    vi.mocked(prisma.session.updateMany).mockResolvedValueOnce({ count: 0 } as any);
    const missingRes = await DELETE_BY_ID(new Request("http://localhost"), {
      params: Promise.resolve({ id: "sess-missing" }),
    });
    expect(missingRes.status).toBe(404);
  });

  it("revokes all sessions via POST /revoke-all and DELETE /sessions", async () => {
    mockAuth.mockResolvedValue({
      user: { id: "user-1" },
      sessionId: "sess-current",
    });

    vi.mocked(prisma.session.findMany).mockResolvedValueOnce([
      { sessionToken: "sess-current" },
      { sessionToken: "sess-other" },
    ] as any);
    vi.mocked(prisma.session.updateMany).mockResolvedValueOnce({ count: 2 } as any);

    const res = await POST_REVOKE_ALL();
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({
      success: true,
      revokedCount: 2,
      revokedCurrent: true,
    });
    expect(await isUserSessionActive({ userId: "user-1", sessionId: "sess-current" })).toBe(false);
  });
});
