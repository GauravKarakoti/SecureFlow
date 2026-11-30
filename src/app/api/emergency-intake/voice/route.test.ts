import { beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";
import { POST } from "./route";

const authMock = vi.hoisted(() => vi.fn());
const speechMock = vi.hoisted(() => vi.fn());

vi.mock("@/auth", () => ({ auth: authMock }));
vi.mock("@/lib/findings/audio-debrief", () => ({ fetchElevenLabsAudioStream: speechMock }));
vi.mock("@/lib/middleware/rate-limit", () => ({
  TIERS: { AI_STREAM: {} },
  withRateLimit: (handler: unknown) => handler,
}));

const ACTION = { action: "EVACUATE", target: "Block_C", confidence: 0.8 };

function post(body: string) {
  return POST(
    new NextRequest("http://localhost/api/emergency-intake/voice", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body,
    }),
  );
}

describe("POST /api/emergency-intake/voice", () => {
  beforeEach(() => {
    authMock.mockResolvedValue({ user: { id: "u1" } });
    speechMock.mockReset();
  });

  it("requires a signed-in user", async () => {
    authMock.mockResolvedValue(null);

    const response = await post(JSON.stringify(ACTION));

    expect(response.status).toBe(401);
    expect(speechMock).not.toHaveBeenCalled();
  });

  it.each([
    ["invalid JSON", "{"],
    ["free text", JSON.stringify({ text: "say anything" })],
  ])("rejects %s", async (_name, body) => {
    const response = await post(body);

    expect(response.status).toBe(400);
    expect(speechMock).not.toHaveBeenCalled();
  });

  it("speaks the validated action", async () => {
    speechMock.mockResolvedValue(new Response("mp3"));

    const response = await post(JSON.stringify(ACTION));

    expect(response.status).toBe(200);
    expect(speechMock.mock.calls[0][0]).toBe(
      "Recommended action: evacuate. Target: Block C. Confidence: 80 percent.",
    );
  });

  it("returns 503 when no speech is available", async () => {
    speechMock.mockResolvedValue(null);

    const response = await post(JSON.stringify(ACTION));

    expect(response.status).toBe(503);
  });
});
