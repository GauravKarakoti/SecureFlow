import { describe, it, expect, vi, beforeEach } from "vitest";
import prisma from "@/lib/prisma";
import {
  _clearSessionRevocationCachesForTest,
  createUserSessionRecord,
  isUserSessionActive,
  listUserSessions,
  maskIpPrefix,
  revokeAllUserSessions,
  revokeUserSession,
  summarizeUserAgent,
  touchUserSession,
} from "./sessions";

describe("tracked user sessions (#2729)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    _clearSessionRevocationCachesForTest();
  });

  describe("maskIpPrefix", () => {
    it("truncates IPv4 addresses to /24 so full IPs are never stored", () => {
      const masked = maskIpPrefix("203.0.113.42");
      expect(masked).toBe("203.0.113.0/24");
      expect(masked).not.toContain(".42");
    });

    it("truncates IPv4-mapped IPv6 and native IPv6 addresses to /48", () => {
      expect(maskIpPrefix("::ffff:198.51.100.77")).toBe("198.51.100.0/24");
      const maskedV6 = maskIpPrefix("2001:db8:abcd:1234:5678::9");
      expect(maskedV6).toBe("2001:db8:abcd::/48");
      expect(maskedV6).not.toContain("1234");
    });

    it("returns null for empty or unknown IPs", () => {
      expect(maskIpPrefix("unknown")).toBeNull();
      expect(maskIpPrefix(null)).toBeNull();
      expect(maskIpPrefix("")).toBeNull();
    });
  });

  describe("summarizeUserAgent", () => {
    it("normalizes browser and OS without keeping full raw fingerprint strings", () => {
      expect(
        summarizeUserAgent(
          "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        ),
      ).toBe("Chrome on Linux");
      expect(
        summarizeUserAgent(
          "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1",
        ),
      ).toBe("Safari on iOS");
      expect(
        summarizeUserAgent(
          "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Edg/131.0.0.0",
        ),
      ).toBe("Edge on Windows");
      expect(summarizeUserAgent("curl/8.5.0")).toBe("CLI / HTTP client");
      expect(summarizeUserAgent("")).toBe("Unknown device");
    });
  });

  describe("create, list, touch, revoke, and revoke-all", () => {
    it("creates session metadata without full IP and lists sessions marking the current one", async () => {
      const headers = new Headers({
        "user-agent":
          "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
      });

      const created = await createUserSessionRecord({
        userId: "user-1",
        headers,
        clientIp: "198.51.100.88",
        nowMs: 1_700_000_000_000,
      });

      expect(created.userAgent).toBe("Chrome on macOS");
      expect(created.ipPrefix).toBe("198.51.100.0/24");
      expect(prisma.session.create).toHaveBeenCalledWith({
        data: expect.objectContaining({
          sessionToken: created.sessionId,
          userId: "user-1",
          userAgent: "Chrome on macOS",
          ipPrefix: "198.51.100.0/24",
          revokedAt: null,
        }),
      });
      const serialized = JSON.stringify(vi.mocked(prisma.session.create).mock.calls[0][0]);
      expect(serialized).not.toContain("198.51.100.88");

      vi.mocked(prisma.session.findMany).mockResolvedValueOnce([
        {
          sessionToken: created.sessionId,
          userAgent: "Chrome on macOS",
          ipPrefix: "198.51.100.0/24",
          createdAt: created.createdAt,
          lastSeenAt: created.lastSeenAt,
          expires: created.expires,
        },
        {
          sessionToken: "sess-lost-phone",
          userAgent: "Safari on iOS",
          ipPrefix: "203.0.113.0/24",
          createdAt: new Date(1_699_900_000_000),
          lastSeenAt: new Date(1_699_950_000_000),
          expires: created.expires,
        },
      ] as any);

      const list = await listUserSessions("user-1", { currentSessionId: created.sessionId });
      expect(list).toHaveLength(2);
      expect(list[0]).toMatchObject({
        id: created.sessionId,
        userAgent: "Chrome on macOS",
        ipPrefix: "198.51.100.0/24",
        isCurrent: true,
      });
      expect(list[1]).toMatchObject({
        id: "sess-lost-phone",
        userAgent: "Safari on iOS",
        ipPrefix: "203.0.113.0/24",
        isCurrent: false,
      });
    });

    it("revokes a specific session and invalidates it immediately on the next check", async () => {
      vi.mocked(prisma.session.updateMany).mockResolvedValueOnce({ count: 1 } as any);

      const res = await revokeUserSession("user-1", "sess-lost-phone", {
        currentSessionId: "sess-current",
      });
      expect(res).toEqual({ revoked: true, revokedCurrent: false });

      // Next request carrying the revoked session is immediately rejected
      expect(
        await isUserSessionActive({
          userId: "user-1",
          sessionId: "sess-lost-phone",
          issuedAt: 1_700_000_000_000,
        }),
      ).toBe(false);

      // Unrevoked current session stays active
      expect(
        await isUserSessionActive({
          userId: "user-1",
          sessionId: "sess-current",
          issuedAt: 1_700_000_000_000,
        }),
      ).toBe(true);

      // Revoking a session belonging to another user returns revoked=false
      vi.mocked(prisma.session.updateMany).mockResolvedValueOnce({ count: 0 } as any);
      const denied = await revokeUserSession("user-other", "sess-current");
      expect(denied).toEqual({ revoked: false, revokedCurrent: false });
    });

    it("revokes all sessions on Sign out everywhere and invalidates older tokens while allowing newer logins", async () => {
      vi.mocked(prisma.session.findMany).mockResolvedValueOnce([
        { sessionToken: "sess-1" },
        { sessionToken: "sess-2" },
      ] as any);
      vi.mocked(prisma.session.updateMany).mockResolvedValueOnce({ count: 2 } as any);

      const revokeTime = 1_700_000_500_000;
      const res = await revokeAllUserSessions("user-1", { nowMs: revokeTime });
      expect(res).toEqual({ revokedCount: 2, revokedCurrent: true });

      // Both previous sessions and any pre-existing token issued before revokeTime are invalid
      expect(
        await isUserSessionActive({
          userId: "user-1",
          sessionId: "sess-1",
          issuedAt: revokeTime - 10_000,
        }),
      ).toBe(false);
      expect(
        await isUserSessionActive({
          userId: "user-1",
          sessionId: null,
          issuedAt: revokeTime - 1_000,
        }),
      ).toBe(false);

      // A brand-new login created after revokeTime is active
      expect(
        await isUserSessionActive({
          userId: "user-1",
          sessionId: "sess-fresh-login",
          issuedAt: revokeTime + 5_000,
        }),
      ).toBe(true);
    });

    it("touches lastSeenAt with sanitized approximate metadata", async () => {
      await touchUserSession({
        sessionId: "sess-1",
        userId: "user-1",
        headers: new Headers({ "user-agent": "Mozilla/5.0 (Windows NT 10.0) Firefox/132.0" }),
        nowMs: 1_700_000_120_000,
      });

      expect(prisma.session.updateMany).toHaveBeenCalledWith({
        where: {
          sessionToken: "sess-1",
          userId: "user-1",
          revokedAt: null,
        },
        data: expect.objectContaining({
          lastSeenAt: new Date(1_700_000_120_000),
          userAgent: "Firefox on Windows",
        }),
      });
    });
  });
});
