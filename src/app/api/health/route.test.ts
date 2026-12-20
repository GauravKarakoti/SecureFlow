import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const mockAuth = vi.hoisted(() => vi.fn());
const mockQueryRaw = vi.hoisted(() => vi.fn());

vi.mock("@/auth", () => ({ auth: mockAuth }));
vi.mock("@/lib/prisma", () => ({
  default: { $queryRaw: mockQueryRaw },
}));

import { GET } from "./route";

describe("GET /api/health", () => {
  const originalFetch = globalThis.fetch;

  beforeEach(() => {
    vi.clearAllMocks();
    mockQueryRaw.mockResolvedValue([{ "?column?": 1 }]);
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  it("returns 200 with status ok when DB responds without calling auth, Groq, or GitHub", async () => {
    const fetchSpy = vi.fn();
    globalThis.fetch = fetchSpy as unknown as typeof fetch;

    const res = await GET();
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store, no-cache, must-revalidate");

    const body = await res.json();
    expect(body).toEqual({ status: "ok" });
    expect(Object.keys(body)).toEqual(["status"]);
    expect(mockQueryRaw).toHaveBeenCalledTimes(1);
    expect(mockAuth).not.toHaveBeenCalled();
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("returns 503 with minimal payload when DB fails without exposing secrets or internal details", async () => {
    process.env.DATABASE_URL = "postgresql://secret:supersecret@db.internal:5432/secureflow";
    process.env.AUTH_SECRET = "super-secret-value";
    mockQueryRaw.mockRejectedValueOnce(
      new Error(
        "FATAL: password authentication failed at postgresql://secret:supersecret@db.internal:5432/secureflow",
      ),
    );

    const res = await GET();
    expect(res.status).toBe(503);
    expect(res.headers.get("cache-control")).toBe("no-store, no-cache, must-revalidate");

    const body = await res.json();
    expect(body).toEqual({ status: "error" });
    expect(Object.keys(body)).toEqual(["status"]);

    const raw = JSON.stringify(body);
    expect(raw).not.toContain("postgresql://");
    expect(raw).not.toContain("supersecret");
    expect(raw).not.toContain("db.internal");
    expect(raw).not.toContain("super-secret-value");
    expect(raw).not.toContain("password authentication failed");
    expect(raw).not.toContain("version");
    expect(raw).not.toContain("uptime");
  });
});
