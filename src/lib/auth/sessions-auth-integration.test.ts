import { describe, it, expect, vi, beforeEach } from "vitest";

vi.unmock("@/auth");

const {
  captured,
  mockNextAuthFn,
  mockUserFindUnique,
  mockSessionFindUnique,
  mockSessionUpdateMany,
} = vi.hoisted(() => ({
  captured: { config: null as any },
  mockNextAuthFn: vi.fn(),
  mockUserFindUnique: vi.fn(),
  mockSessionFindUnique: vi.fn(),
  mockSessionUpdateMany: vi.fn(),
}));

vi.mock("next-auth", () => ({
  default: vi.fn((config: unknown) => {
    captured.config = config;
    return {
      handlers: {},
      signIn: vi.fn(),
      signOut: vi.fn(),
      auth: mockNextAuthFn,
    };
  }),
}));

vi.mock("next-auth/providers/github", () => ({
  default: vi.fn(() => ({ id: "github" })),
}));

vi.mock("@auth/prisma-adapter", () => ({
  PrismaAdapter: vi.fn(() => ({})),
}));

vi.mock("@/lib/prisma", () => ({
  default: {
    user: { findUnique: mockUserFindUnique },
    session: {
      create: vi.fn(async (args: any) => args?.data),
      findUnique: mockSessionFindUnique,
      findMany: vi.fn(async () => [{ sessionToken: "sess-1" }]),
      updateMany: mockSessionUpdateMany,
    },
  },
}));

import { auth } from "@/auth";
import {
  _clearSessionRevocationCachesForTest,
  revokeAllUserSessions,
  revokeUserSession,
} from "./sessions";

describe("NextAuth session revocation enforcement on next request (#2729)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    _clearSessionRevocationCachesForTest();
  });

  it("invalidates auth() and session callback on the very next request after revokeUserSession", async () => {
    mockUserFindUnique.mockResolvedValue({ id: "user-1" });
    mockSessionFindUnique.mockResolvedValue({
      userId: "user-1",
      revokedAt: null,
      expires: new Date(Date.now() + 60_000),
    });
    mockNextAuthFn.mockResolvedValue({
      user: { id: "user-1", name: "Alice", roles: ["USER"] },
      sessionId: "sess-1",
      expires: "2027-01-01T00:00:00.000Z",
    });

    // Active before revoke
    const active = await auth();
    expect(active?.user?.id).toBe("user-1");

    // Revoke sess-1
    mockSessionUpdateMany.mockResolvedValueOnce({ count: 1 });
    const rev = await revokeUserSession("user-1", "sess-1");
    expect(rev.revoked).toBe(true);

    // Next request through auth() returns null
    expect(await auth()).toBeNull();

    // Next session() callback call returns null and jwt() clears claims
    const sessAfter = await captured.config.callbacks.session({
      session: { user: { id: "user-1" } },
      token: { userId: "user-1", sub: "user-1", sessionId: "sess-1", sessionIssuedAt: Date.now() },
    });
    expect(sessAfter).toBeNull();

    const jwtAfter = await captured.config.callbacks.jwt({
      token: {
        userId: "user-1",
        sub: "user-1",
        sessionId: "sess-1",
        roles: ["USER"],
        sessionIssuedAt: Date.now(),
      },
    });
    expect(jwtAfter.revoked).toBe(true);
    expect(jwtAfter.roles).toEqual([]);
  });

  it("invalidates auth() on next request after Sign out everywhere (revokeAllUserSessions)", async () => {
    mockUserFindUnique.mockResolvedValue({ id: "user-1" });
    mockNextAuthFn.mockResolvedValue({
      user: { id: "user-1", name: "Alice", roles: ["USER"] },
      sessionId: "sess-1",
      expires: "2027-01-01T00:00:00.000Z",
    });

    mockSessionUpdateMany.mockResolvedValueOnce({ count: 1 });
    await revokeAllUserSessions("user-1");

    expect(await auth()).toBeNull();
  });
});
