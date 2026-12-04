import { beforeEach, describe, expect, it, vi } from "vitest";

const { mockRedis, mockGenerate } = vi.hoisted(() => ({
  mockRedis: { get: vi.fn(), set: vi.fn() },
  mockGenerate: vi.fn(),
}));

vi.mock("@/lib/redis", () => ({ redis: mockRedis }));
vi.mock("@/ai/genkit", () => ({
  getAiInstance: () => ({ generate: mockGenerate }),
  getDefaultModelRef: () => "local-test-model",
  getSecurityExplanationModelChain: () => ["local-test-model"],
}));
vi.mock("dotenv/config", () => ({}));

import { developerReceivesAISecurityExplanations } from "./developer-receives-ai-security-explanations";

const finding = {
  findingType: "Vulnerability",
  severity: "HIGH",
  description: "SQL injection",
  fileLocation: "src/db.ts",
  codeSnippet: "db.query(userInput)",
};

describe("explanation cache recovery", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockRedis.set.mockResolvedValue("OK");
    mockGenerate.mockResolvedValue({
      text: JSON.stringify({
        explanation: "Untrusted input reaches the SQL query.",
        remediationSuggestions: "Use parameterized queries.",
      }),
    });
  });

  it("regenerates and repairs a malformed cached explanation", async () => {
    mockRedis.get.mockResolvedValue("{}");
    const result = await developerReceivesAISecurityExplanations(finding);
    expect(result.explanation).toContain("SQL query");
    expect(mockGenerate).toHaveBeenCalledOnce();
    const cacheWrites = mockRedis.set.mock.calls.filter(([key]) =>
      String(key).startsWith("ai-explanation:"),
    );
    expect(cacheWrites).toHaveLength(1);
    expect(JSON.parse(cacheWrites[0][1])).toEqual(result);
  });

  it("serves a valid cached explanation without generation", async () => {
    mockRedis.get.mockResolvedValue(
      JSON.stringify({
        explanation: "Cached finding",
        remediationSuggestions: "Cached fix",
        promptInjectionSuspected: false,
      }),
    );
    expect(await developerReceivesAISecurityExplanations(finding)).toMatchObject({
      explanation: "Cached finding",
    });
    expect(mockGenerate).not.toHaveBeenCalled();
    expect(
      mockRedis.set.mock.calls.filter(([key]) => String(key).startsWith("ai-explanation:")),
    ).toHaveLength(0);
  });
});
