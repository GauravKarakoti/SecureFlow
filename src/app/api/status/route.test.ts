import { beforeEach, describe, expect, it, vi } from "vitest";
import type { HealthReport } from "@/lib/health-check";

const mockAuth = vi.hoisted(() => vi.fn());
const mockRunHealthCheck = vi.hoisted(() => vi.fn());

vi.mock("@/auth", () => ({ auth: mockAuth }));
vi.mock("@/lib/health-check", () => ({ runHealthCheck: mockRunHealthCheck }));

import { GET } from "./route";

function report(status: HealthReport["status"]): HealthReport {
  return {
    status,
    timestamp: "2026-09-19T00:00:00.000Z",
    uptime: 12,
    components: [
      { name: "PostgreSQL", status: status === "down" ? "down" : "healthy", latencyMs: 4 },
      { name: "Redis", status: "healthy", latencyMs: 2 },
    ],
  };
}

beforeEach(() => {
  mockAuth.mockReset().mockResolvedValue({ user: { id: "user-1" } });
  mockRunHealthCheck.mockReset().mockResolvedValue(report("healthy"));
});

describe("GET /api/status", () => {
  it("returns 401 when unauthenticated", async () => {
    mockAuth.mockResolvedValueOnce(null);

    const res = await GET();
    expect(res.status).toBe(401);
    expect(mockRunHealthCheck).not.toHaveBeenCalled();
  });

  it("returns full component health report for authenticated users", async () => {
    const res = await GET();
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store, no-cache, must-revalidate");
    expect(await res.json()).toEqual(report("healthy"));
  });

  it("returns 503 when an essential component is down", async () => {
    mockRunHealthCheck.mockResolvedValueOnce(report("down"));
    const res = await GET();
    expect(res.status).toBe(503);
  });

  it("returns an SSE stream when stream=true is provided", async () => {
    const abortController = new AbortController();
    const req = {
      nextUrl: new URL("http://localhost:3000/api/status?stream=true"),
      headers: new Headers(),
      signal: abortController.signal,
    } as any;

    const res = await GET(req);
    expect(res.headers.get("Content-Type")).toBe("text/event-stream");
    expect(res.headers.get("Cache-Control")).toBe("no-cache, no-transform");
    await res.body?.cancel();
    abortController.abort();
  });
});
