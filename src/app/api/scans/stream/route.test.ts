import { describe, it, expect, vi, beforeEach } from "vitest";

const { mockAuth, mockCheckRateLimitDetailed, mockPublish, mockDuplicate, subscribers } =
  vi.hoisted(() => {
    const subs: Array<{
      channel: string | null;
      handlers: Record<string, (...args: any[]) => void>;
      unsubscribe: ReturnType<typeof vi.fn>;
      disconnect: ReturnType<typeof vi.fn>;
    }> = [];

    return {
      mockAuth: vi.fn(),
      mockCheckRateLimitDetailed: vi.fn(),
      mockPublish: vi.fn(),
      subscribers: subs,
      mockDuplicate: vi.fn(() => {
        const sub = {
          channel: null as string | null,
          handlers: {} as Record<string, (...args: any[]) => void>,
          unsubscribe: vi.fn().mockResolvedValue(1),
          disconnect: vi.fn(),
        };
        subs.push(sub);
        return {
          on: vi.fn((event: string, cb: (...args: any[]) => void) => {
            sub.handlers[event] = cb;
          }),
          subscribe: vi.fn(async (channel: string) => {
            sub.channel = channel;
            return 1;
          }),
          unsubscribe: sub.unsubscribe,
          disconnect: sub.disconnect,
        };
      }),
    };
  });

vi.mock("@/auth", () => ({
  auth: mockAuth,
}));

vi.mock("@/lib/redis", () => ({
  checkRateLimitDetailed: mockCheckRateLimitDetailed,
}));

vi.mock("@/lib/queue/redis", () => ({
  redis: {
    publish: mockPublish,
    duplicate: mockDuplicate,
  },
}));

import { GET } from "./route";
import { publishScanStatusEvent, scanStatusChannelForUser } from "@/lib/scan-status-events";

async function readChunks(reader: ReadableStreamDefaultReader<Uint8Array>, count: number) {
  const decoder = new TextDecoder();
  const chunks: string[] = [];
  for (let i = 0; i < count; i++) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(decoder.decode(value));
  }
  return chunks.join("");
}

describe("GET /api/scans/stream (#2554)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    subscribers.length = 0;
    mockAuth.mockResolvedValue({ user: { id: "user-123" } });
    mockCheckRateLimitDetailed.mockResolvedValue({
      allowed: true,
      remaining: 9,
      limit: 10,
      resetAt: new Date(Date.now() + 60_000),
    });
  });

  it("returns 401 Unauthorized when the user is not authenticated", async () => {
    mockAuth.mockResolvedValueOnce(null);

    const res = await GET(new Request("http://localhost/api/scans/stream"));

    expect(res.status).toBe(401);
    const body = await res.json();
    expect(body).toEqual({ error: "Unauthorized" });
    expect(mockDuplicate).not.toHaveBeenCalled();
  });

  it("returns 429 when the user stream rate limit is exceeded", async () => {
    mockCheckRateLimitDetailed.mockResolvedValueOnce({
      allowed: false,
      remaining: 0,
      limit: 10,
      resetAt: new Date(Date.now() + 30_000),
    });

    const res = await GET(new Request("http://localhost/api/scans/stream"));

    expect(res.status).toBe(429);
    expect(res.headers.get("Retry-After")).toBeTruthy();
    expect(res.headers.get("X-RateLimit-Limit")).toBe("10");
    expect(res.headers.get("X-RateLimit-Remaining")).toBe("0");
    expect(res.headers.get("X-RateLimit-Reset")).toBeTruthy();
    expect(mockDuplicate).not.toHaveBeenCalled();
  });

  it("scopes the Redis subscription strictly to the authenticated user and ignores other users' channels", async () => {
    const controller = new AbortController();
    const res = await GET(
      new Request("http://localhost/api/scans/stream", { signal: controller.signal }),
    );

    expect(res.status).toBe(200);
    expect(res.headers.get("Content-Type")).toContain("text/event-stream");
    expect(res.headers.get("X-RateLimit-Limit")).toBe("10");
    expect(res.headers.get("X-RateLimit-Remaining")).toBe("9");
    expect(res.headers.get("X-RateLimit-Reset")).toBeTruthy();
    expect(mockCheckRateLimitDetailed).toHaveBeenCalledWith(
      "rate-limit:scans-stream:user:user-123",
      expect.any(Number),
      expect.any(Number),
    );

    const sub = subscribers[0];
    expect(sub.channel).toBe(scanStatusChannelForUser("user-123"));

    const reader = res.body!.getReader();
    const initial = await readChunks(reader, 1);
    expect(initial).toContain(JSON.stringify({ type: "connected" }));

    // Simulate a message on another user's channel (must be ignored)
    sub.handlers.message?.(
      scanStatusChannelForUser("other-user-999"),
      JSON.stringify({
        eventId: "evt-other",
        type: "COMPLETED",
        repositoryId: "repo-other",
        repositoryFullName: "other/repo",
        prNumber: 99,
        status: "BLOCKED",
        timestamp: new Date().toISOString(),
      }),
    );

    // Simulate an event on the authenticated user's channel
    sub.handlers.message?.(
      scanStatusChannelForUser("user-123"),
      JSON.stringify({
        eventId: "evt-1",
        type: "STARTED",
        repositoryId: "repo-1",
        repositoryFullName: "acme/api",
        prNumber: 42,
        pullRequestId: "pr-42",
        status: "SCANNING",
        timestamp: new Date().toISOString(),
      }),
    );

    const streamed = await readChunks(reader, 1);
    expect(streamed).toContain('"type":"scan_status"');
    expect(streamed).toContain('"repositoryFullName":"acme/api"');
    expect(streamed).toContain('"status":"SCANNING"');
    expect(streamed).not.toContain("other/repo");

    controller.abort();
    expect(sub.unsubscribe).toHaveBeenCalledWith(scanStatusChannelForUser("user-123"));
    expect(sub.disconnect).toHaveBeenCalled();
  });

  it("publishes scan status events only to the owning user's Redis channel", async () => {
    await publishScanStatusEvent("user-abc", {
      type: "COMPLETED",
      repositoryId: "repo-abc",
      repositoryFullName: "acme/web",
      prNumber: 7,
      pullRequestId: "pr-7",
      status: "PASS",
      findingsCount: 0,
    });

    expect(mockPublish).toHaveBeenCalledTimes(1);
    const [channel, payloadStr] = mockPublish.mock.calls[0];
    expect(channel).toBe("scan-status:user-abc");
    const payload = JSON.parse(payloadStr);
    expect(payload.type).toBe("COMPLETED");
    expect(payload.repositoryFullName).toBe("acme/web");
    expect(payload.status).toBe("PASS");
    expect(payload.eventId).toBeTruthy();
  });
});
