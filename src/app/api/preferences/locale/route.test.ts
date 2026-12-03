import { describe, it, expect, vi, beforeEach } from "vitest";
import { NextRequest } from "next/server";

const { mockAuth, mockUserUpdate, mockUserFindUnique } = vi.hoisted(() => ({
  mockAuth: vi.fn(),
  mockUserUpdate: vi.fn(),
  mockUserFindUnique: vi.fn(),
}));

vi.mock("@/auth", () => ({
  auth: mockAuth,
}));

vi.mock("@/lib/prisma", () => ({
  default: {
    user: {
      update: mockUserUpdate,
      findUnique: mockUserFindUnique,
    },
  },
}));

import { GET, POST } from "./route";

describe("/api/preferences/locale (#2367)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockAuth.mockResolvedValue({ user: { id: "user-1" } });
    mockUserUpdate.mockResolvedValue({ id: "user-1", preferredLocale: "hi" });
    mockUserFindUnique.mockResolvedValue({ preferredLocale: "hi" });
  });

  it("rejects unsupported locales with 400", async () => {
    const res = await POST(
      new NextRequest("http://localhost/api/preferences/locale", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ locale: "xx" }),
      }),
    );
    expect(res.status).toBe(400);
    expect(mockUserUpdate).not.toHaveBeenCalled();
  });

  it("persists valid locale on User record and sets cookie across sessions", async () => {
    const res = await POST(
      new NextRequest("http://localhost/api/preferences/locale", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ locale: "hi" }),
      }),
    );

    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body).toEqual({ ok: true, locale: "hi", persistedToUser: true });
    expect(mockUserUpdate).toHaveBeenCalledWith({
      where: { id: "user-1" },
      data: { preferredLocale: "hi" },
    });
    expect(res.cookies.get("secureflow-locale")?.value).toBe("hi");
  });

  it("returns saved User preferredLocale from GET", async () => {
    const res = await GET();
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.locale).toBe("hi");
  });
});
