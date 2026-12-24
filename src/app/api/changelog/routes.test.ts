import { beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";

const mocks = vi.hoisted(() => ({
  auth: vi.fn(),
  findUnique: vi.fn(),
  update: vi.fn(),
}));

vi.mock("@/auth", () => ({
  auth: mocks.auth,
}));

vi.mock("@/lib/prisma", () => ({
  default: {
    user: {
      findUnique: mocks.findUnique,
      update: mocks.update,
    },
  },
}));

import { GET as getWhatsNew } from "./whats-new/route";
import { POST as postMarkRead } from "./read/route";
import { getLatestChangelogVersion } from "@/lib/changelog";

describe("Changelog What's New API routes (#3080)", () => {
  const latestVersion = getLatestChangelogVersion();

  beforeEach(() => {
    vi.clearAllMocks();
    mocks.update.mockResolvedValue({});
  });

  it("returns 401 for unauthenticated requests", async () => {
    mocks.auth.mockResolvedValueOnce(null);
    const getRes = await getWhatsNew();
    expect(getRes.status).toBe(401);

    mocks.auth.mockResolvedValueOnce(null);
    const postRes = await postMarkRead(
      new NextRequest("http://localhost:9002/api/changelog/read", { method: "POST" }),
    );
    expect(postRes.status).toBe(401);
  });

  it("returns zero unread entries for new users on first login and initializes baseline", async () => {
    mocks.auth.mockResolvedValueOnce({ user: { id: "new-user-1" } });
    mocks.findUnique.mockResolvedValueOnce({ lastSeenChangelogVersion: null });

    const res = await getWhatsNew();
    expect(res.status).toBe(200);
    const body = await res.json();

    expect(body.hasUnread).toBe(false);
    expect(body.unreadCount).toBe(0);
    expect(body.unreadEntries).toEqual([]);
    expect(body.latestVersion).toBe(latestVersion);
    expect(mocks.update).toHaveBeenCalledWith({
      where: { id: "new-user-1" },
      data: { lastSeenChangelogVersion: latestVersion },
    });
  });

  it("returns entries newer than the user's last seen version", async () => {
    mocks.auth.mockResolvedValueOnce({ user: { id: "returning-user-1" } });
    mocks.findUnique.mockResolvedValueOnce({ lastSeenChangelogVersion: "4.1.0" });

    const res = await getWhatsNew();
    expect(res.status).toBe(200);
    const body = await res.json();

    expect(body.hasUnread).toBe(true);
    expect(body.unreadCount).toBeGreaterThanOrEqual(2);
    expect(body.lastSeenVersion).toBe("4.1.0");
    expect(body.unreadEntries.map((e: { version: string }) => e.version)).toContain("4.3.0");
    expect(body.unreadEntries.map((e: { version: string }) => e.version)).toContain("4.2.0");
    expect(body.unreadEntries.map((e: { version: string }) => e.version)).not.toContain("4.1.0");
    expect(mocks.update).not.toHaveBeenCalled();
  });

  it("marks entries as read up to the latest version when POST /api/changelog/read is called", async () => {
    mocks.auth.mockResolvedValueOnce({ user: { id: "returning-user-1" } });

    const req = new NextRequest("http://localhost:9002/api/changelog/read", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ version: latestVersion }),
    });
    const res = await postMarkRead(req);
    expect(res.status).toBe(200);

    const body = await res.json();
    expect(body).toEqual({ ok: true, lastSeenVersion: latestVersion });
    expect(mocks.update).toHaveBeenCalledWith({
      where: { id: "returning-user-1" },
      data: { lastSeenChangelogVersion: latestVersion },
    });
  });

  it("rejects invalid version strings with 400", async () => {
    mocks.auth.mockResolvedValueOnce({ user: { id: "returning-user-1" } });

    const req = new NextRequest("http://localhost:9002/api/changelog/read", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ version: "not-a-semver" }),
    });
    const res = await postMarkRead(req);
    expect(res.status).toBe(400);
    expect(mocks.update).not.toHaveBeenCalled();
  });
});
