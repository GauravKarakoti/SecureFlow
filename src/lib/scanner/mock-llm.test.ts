import { afterEach, describe, expect, it, vi } from "vitest";
import { awaitMockLlmLatency, getMockLlmLatencyMs, isMockLlmEnabled } from "./mock-llm";
import { verifySingleCriticalFinding } from "./critical-verification";
import { ArmorIQScanner } from "@/lib/armor/scanner";

vi.mock("@/lib/prisma", () => ({
  default: {
    globalIgnorePattern: { findMany: vi.fn(async () => []) },
    globalSafePlaceholder: { findMany: vi.fn(async () => []) },
  },
}));

describe("MOCK_LLM helper & scanner integration (#2548)", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it("returns false when MOCK_LLM is unset or false", () => {
    expect(isMockLlmEnabled({})).toBe(false);
    expect(isMockLlmEnabled({ MOCK_LLM: "false" })).toBe(false);
  });

  it("enables mock mode with synthetic placeholder GROQ_API_KEY", () => {
    expect(
      isMockLlmEnabled({
        MOCK_LLM: "true",
        GROQ_API_KEY: "mock-llm-key-load-testing-only",
      }),
    ).toBe(true);
    expect(isMockLlmEnabled({ MOCK_LLM: "1", GROQ_API_KEY: "dummy-key" })).toBe(true);
  });

  it("refuses MOCK_LLM when GROQ_API_KEY matches a live Groq key pattern", () => {
    expect(() =>
      isMockLlmEnabled({
        MOCK_LLM: "true",
        GROQ_API_KEY: "gsk_AbCdEfGhIjKlMnOpQrStUvWxYz123456",
      }),
    ).toThrow(/Refusing MOCK_LLM=true/);
  });

  it("parses and clamps MOCK_LLM_LATENCY_MS cleanly", async () => {
    expect(getMockLlmLatencyMs({})).toBe(0);
    expect(getMockLlmLatencyMs({ MOCK_LLM_LATENCY_MS: "-5" })).toBe(0);
    expect(getMockLlmLatencyMs({ MOCK_LLM_LATENCY_MS: "invalid" })).toBe(0);
    expect(getMockLlmLatencyMs({ MOCK_LLM_LATENCY_MS: "25" })).toBe(25);
    expect(getMockLlmLatencyMs({ MOCK_LLM_LATENCY_MS: "50000" })).toBe(10_000);
    await expect(awaitMockLlmLatency({ MOCK_LLM_LATENCY_MS: "0" })).resolves.toBeUndefined();
  });

  it("skips external Groq verification calls when MOCK_LLM=true", async () => {
    vi.stubEnv("MOCK_LLM", "true");
    vi.stubEnv("GROQ_API_KEY", "mock-llm-key-load-testing-only");

    const res = await verifySingleCriticalFinding({
      type: "Vulnerability",
      severity: "CRITICAL",
      description: "Synthetic test finding",
      fileLocation: "src/app.ts",
      codeSnippet: "const query = userInput;",
      lineStart: 1,
      lineEnd: 2,
    });

    expect(res.decision).toBe("CONFIRM");
    expect(res.reason).toContain("MOCK_LLM enabled");
  });

  it("skips external Groq diff scan calls in ArmorIQScanner when MOCK_LLM=true", async () => {
    vi.stubEnv("MOCK_LLM", "true");
    vi.stubEnv("GROQ_API_KEY", "mock-llm-key-load-testing-only");

    const scanner = new ArmorIQScanner();
    const findings = await scanner.scanPullRequest([
      {
        filename: "src/example.ts",
        patch: "@@ -1,1 +1,2 @@\n+export const greeting = 'hello world';\n",
      },
    ]);

    expect(findings).toEqual([]);
    expect(scanner.lastTokenUsage.totalTokens).toBe(0);
  });
});
