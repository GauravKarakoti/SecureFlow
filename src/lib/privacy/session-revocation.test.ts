import { describe, it, expect, vi, beforeEach } from "vitest";

vi.unmock("@/auth");

const { captured, mockFindUnique } = vi.hoisted(() => ({
  captured: { config: null as any },
  mockFindUnique: vi.fn(),
}));

const { mockNextAuthFn } = vi.hoisted(() => ({
  mockNextAuthFn: vi.fn(async () => ({
    user: { id: "user-deleted-1", name: "Alice", roles: ["USER"] },
    expires: "2027-01-01T00:00:00.000Z",
  })),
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
    user: {
      findUnique: mockFindUnique,
    },
  },
}));

import { auth, ROLES_REFRESH_INTERVAL_MS } from "@/auth";
import { markUserSessionRevoked, _clearRevokedUsersForTest } from "./session-revocation";

describe("Deleted account session invalidation (#2409)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    _clearRevokedUsersForTest();
  });

  it("returns null from auth() immediately after markUserSessionRevoked", async () => {
    mockFindUnique.mockResolvedValue({ id: "user-deleted-1" });
    const before = await auth();
    expect(before?.user?.id).toBe("user-deleted-1");

    await markUserSessionRevoked("user-deleted-1");
    const after = await auth();
    expect(after).toBeNull();
  });

  it("returns null from auth() when User row no longer exists in DB (stale JWT replay)", async () => {
    mockFindUnique.mockResolvedValue(null);
    const result = await auth();
    expect(result).toBeNull();
  });

  it("clears JWT claims and returns null session() when DB user is deleted", async () => {
    mockFindUnique.mockResolvedValue(null);

    const token = await captured.config.callbacks.jwt({
      token: {
        sub: "user-deleted-1",
        userId: "user-deleted-1",
        roles: ["USER"],
        codename: "Tokyo",
        rolesCheckedAt: Date.now() - ROLES_REFRESH_INTERVAL_MS - 1000,
      },
    });

    expect(token.deleted).toBe(true);
    expect(token.roles).toEqual([]);
    expect(token.userId).toBe("");

    const sess = await captured.config.callbacks.session({
      session: { user: { id: "user-deleted-1" } },
      token,
    });
    expect(sess).toBeNull();
  });
});
