import { describe, expect, it, vi } from "vitest";

const mockAuth = vi.hoisted(() => vi.fn());
const mockQueryRaw = vi.hoisted(() => vi.fn());

vi.mock("@/auth", () => ({ auth: mockAuth }));
vi.mock("@/lib/prisma", () => ({
  default: { $queryRaw: mockQueryRaw },
}));

import { GET } from "./route";

describe("GET /api/health (liveness)", () => {
  it("returns 200 with minimal JSON without invoking auth or database", async () => {
    const res = await GET();
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store, no-cache, must-revalidate");

    const body = await res.json();
    expect(body).toEqual({ status: "ok" });
    expect(Object.keys(body)).toEqual(["status"]);
    expect(mockAuth).not.toHaveBeenCalled();
    expect(mockQueryRaw).not.toHaveBeenCalled();
  });

  it("never exposes secrets, version metadata, or connection strings", async () => {
    process.env.DATABASE_URL = "postgresql://secret:pass@db.internal:5432/secureflow";
    process.env.AUTH_SECRET = "super-secret-value";

    const res = await GET();
    const raw = JSON.stringify(await res.json());

    expect(raw).not.toContain("postgresql://");
    expect(raw).not.toContain("super-secret-value");
    expect(raw).not.toContain("version");
    expect(raw).not.toContain("uptime");
  });
});
