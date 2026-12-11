import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";

const { authMock, createApiTokenMock, getApiTokensMock } = vi.hoisted(() => ({
  authMock: vi.fn(),
  createApiTokenMock: vi.fn(),
  getApiTokensMock: vi.fn(),
}));

vi.mock("@/auth", () => ({ auth: authMock }));
vi.mock("@/lib/actions/settings", () => ({
  createApiToken: createApiTokenMock,
  getApiTokens: getApiTokensMock,
}));

import { GET, POST } from "./route";
import {
  IDEMPOTENCY_KEY_HEADER,
  IDEMPOTENCY_REPLAYED_HEADER,
  IDEMPOTENCY_TTL_MS,
  clearIdempotencyMemoryStore,
} from "@/lib/idempotency/idempotency-store";

describe("POST /api/tokens Idempotency-Key (#2651)", () => {
  const validPayload = {
    name: "CLI Automation Token",
    scopes: ["scans:write", "findings:read"],
    expiresInDays: 30,
  };

  beforeEach(() => {
    vi.clearAllMocks();
    clearIdempotencyMemoryStore();
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-12-11T00:00:00.000Z"));
    authMock.mockResolvedValue({ user: { id: "user-tok-1" } });
    getApiTokensMock.mockResolvedValue([]);
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("returns 401 when unauthenticated on GET and POST", async () => {
    authMock.mockResolvedValueOnce(null).mockResolvedValueOnce(null);

    const getRes = await GET();
    expect(getRes.status).toBe(401);

    const postRes = await POST(
      new NextRequest("http://localhost:3000/api/tokens", {
        method: "POST",
        body: JSON.stringify(validPayload),
      }),
    );
    expect(postRes.status).toBe(401);
    expect(createApiTokenMock).not.toHaveBeenCalled();
  });

  it("creates token once and replays cached 201 response across retries without duplicate creation", async () => {
    createApiTokenMock.mockResolvedValueOnce({
      success: true,
      token: "sft_once_only_token_value",
      tokenItem: { id: "tok-1", name: "CLI Automation Token", tokenPrefix: "sft_once" },
    });

    const res1 = await POST(
      new NextRequest("http://localhost:3000/api/tokens", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          [IDEMPOTENCY_KEY_HEADER]: "cli-token-create-1",
        },
        body: JSON.stringify(validPayload),
      }),
    );
    expect(res1.status).toBe(201);
    expect(res1.headers.get(IDEMPOTENCY_KEY_HEADER)).toBe("cli-token-create-1");
    expect(res1.headers.get(IDEMPOTENCY_REPLAYED_HEADER)).toBeNull();
    const body1 = await res1.json();
    expect(body1.token).toBe("sft_once_only_token_value");

    const resRetry = await POST(
      new NextRequest("http://localhost:3000/api/tokens", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          [IDEMPOTENCY_KEY_HEADER]: "cli-token-create-1",
        },
        body: JSON.stringify({
          scopes: validPayload.scopes,
          expiresInDays: 30,
          name: "CLI Automation Token",
        }),
      }),
    );
    expect(resRetry.status).toBe(201);
    expect(resRetry.headers.get(IDEMPOTENCY_REPLAYED_HEADER)).toBe("true");
    expect(await resRetry.json()).toEqual(body1);
    expect(createApiTokenMock).toHaveBeenCalledTimes(1);
  });

  it("returns 422 when reusing the same Idempotency-Key with a different payload", async () => {
    createApiTokenMock.mockResolvedValueOnce({
      success: true,
      token: "sft_first_token",
      tokenItem: { id: "tok-1", name: "CLI Automation Token" },
    });

    const first = await POST(
      new NextRequest("http://localhost:3000/api/tokens", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          [IDEMPOTENCY_KEY_HEADER]: "cli-token-mismatch-1",
        },
        body: JSON.stringify(validPayload),
      }),
    );
    expect(first.status).toBe(201);

    const mismatch = await POST(
      new NextRequest("http://localhost:3000/api/tokens", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          [IDEMPOTENCY_KEY_HEADER]: "cli-token-mismatch-1",
        },
        body: JSON.stringify({ ...validPayload, name: "Different Token Name" }),
      }),
    );
    expect(mismatch.status).toBe(422);
    expect(createApiTokenMock).toHaveBeenCalledTimes(1);
  });

  it("expires idempotency keys after the 24-hour TTL and executes a fresh create", async () => {
    createApiTokenMock
      .mockResolvedValueOnce({
        success: true,
        token: "sft_tok_day1",
        tokenItem: { id: "tok-day1", name: "CLI Automation Token" },
      })
      .mockResolvedValueOnce({
        success: true,
        token: "sft_tok_day2",
        tokenItem: { id: "tok-day2", name: "CLI Automation Token" },
      });

    await POST(
      new NextRequest("http://localhost:3000/api/tokens", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          [IDEMPOTENCY_KEY_HEADER]: "cli-token-expiry-1",
        },
        body: JSON.stringify(validPayload),
      }),
    );

    vi.advanceTimersByTime(IDEMPOTENCY_TTL_MS + 1000);

    const afterExpiry = await POST(
      new NextRequest("http://localhost:3000/api/tokens", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          [IDEMPOTENCY_KEY_HEADER]: "cli-token-expiry-1",
        },
        body: JSON.stringify(validPayload),
      }),
    );
    expect(afterExpiry.status).toBe(201);
    expect(afterExpiry.headers.get(IDEMPOTENCY_REPLAYED_HEADER)).toBeNull();
    expect((await afterExpiry.json()).token).toBe("sft_tok_day2");
    expect(createApiTokenMock).toHaveBeenCalledTimes(2);
  });
});
