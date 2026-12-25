import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  GroqLlmProvider,
  LlmProviderError,
  OpenAiCompatibleLlmProvider,
  PROVIDER_CAPABILITIES,
  classifyLlmProviderError,
  createLlmProvider,
  normalizeLlmUsage,
} from "./provider";

describe("AI Provider Interface & OpenAI-Compatible Self-Hosted Adapter (#3207)", () => {
  const originalEnv = { ...process.env };
  const originalFetch = globalThis.fetch;

  beforeEach(() => {
    process.env = { ...originalEnv };
    delete process.env.AI_PROVIDER;
    delete process.env.AI_BASE_URL;
    delete process.env.AI_MODEL;
    delete process.env.AI_SELF_HOSTED_ONLY;
    delete process.env.AI_DISABLE_EXTERNAL_CALLS;
    delete process.env.MOCK_LLM;
    globalThis.fetch = originalFetch;
  });

  afterEach(() => {
    process.env = originalEnv;
    globalThis.fetch = originalFetch;
    vi.restoreAllMocks();
  });

  describe("Usage & Capabilities Normalization", () => {
    it("normalizes prompt_tokens/completion_tokens and input_tokens/output_tokens usage payloads", () => {
      expect(
        normalizeLlmUsage({
          prompt_tokens: 120,
          completion_tokens: 45,
          total_tokens: 165,
        }),
      ).toEqual({
        promptTokens: 120,
        completionTokens: 45,
        totalTokens: 165,
        reported: true,
      });

      // Computes totalTokens when omitted by local servers
      expect(
        normalizeLlmUsage({
          input_tokens: 80,
          output_tokens: 20,
        }),
      ).toEqual({
        promptTokens: 80,
        completionTokens: 20,
        totalTokens: 100,
        reported: true,
      });

      expect(normalizeLlmUsage(undefined)).toBeUndefined();
      expect(normalizeLlmUsage({})).toBeUndefined();
    });

    it("exposes normalized capabilities per provider (limits, JSON mode, fallback catalog, external flag)", () => {
      expect(PROVIDER_CAPABILITIES.groq.isExternalThirdParty).toBe(true);
      expect(PROVIDER_CAPABILITIES.groq.supportsCloudFallbackCatalog).toBe(true);
      expect(PROVIDER_CAPABILITIES.groq.maxTokensPerRequest).toBe(8192);

      expect(PROVIDER_CAPABILITIES.ollama.isExternalThirdParty).toBe(false);
      expect(PROVIDER_CAPABILITIES.ollama.supportsCloudFallbackCatalog).toBe(false);
      expect(PROVIDER_CAPABILITIES.ollama.maxTokensPerRequest).toBe(4096);

      expect(PROVIDER_CAPABILITIES.custom.supportsJsonObjectResponseFormat).toBe(false);
      expect(PROVIDER_CAPABILITIES.custom.isExternalThirdParty).toBe(false);
    });

    it("normalizes HTTP 429, auth 401, OOM, and timeout errors uniformly across adapters", () => {
      const rateErr = classifyLlmProviderError(
        Object.assign(new Error("Too many requests"), {
          status: 429,
          headers: { "retry-after": "3" },
        }),
        "ollama",
      );
      expect(rateErr.code).toBe("rate_limit");
      expect(rateErr.retryable).toBe(true);
      expect(rateErr.shouldFallbackModel).toBe(true);
      expect(rateErr.retryAfterMs).toBe(3000);

      const authErr = classifyLlmProviderError(
        Object.assign(new Error("Unauthorized"), { status: 401 }),
        "openai",
      );
      expect(authErr.code).toBe("auth");
      expect(authErr.fatal).toBe(true);

      const oomErr = classifyLlmProviderError(
        new Error("model requires more system memory (12.0 GiB) than is available (8.0 GiB)"),
        "ollama",
      );
      expect(oomErr.code).toBe("insufficient_memory");
      expect(oomErr.shouldFallbackModel).toBe(true);

      const timeoutErr = classifyLlmProviderError(
        Object.assign(new Error("Request timed out"), { name: "AbortError" }),
        "vllm",
      );
      expect(timeoutErr.code).toBe("timeout");
      expect(timeoutErr.retryable).toBe(true);
    });
  });

  describe("Provider Selection & External Call Blocking", () => {
    it("selects GroqLlmProvider by default and OpenAiCompatibleLlmProvider for ollama/vllm/custom", () => {
      const groqProvider = createLlmProvider(undefined, {
        env: { GROQ_API_KEY: "test-key" },
      });
      expect(groqProvider).toBeInstanceOf(GroqLlmProvider);
      expect(groqProvider.id).toBe("groq");

      const ollamaProvider = createLlmProvider(undefined, {
        env: { AI_PROVIDER: "ollama", AI_BASE_URL: "http://127.0.0.1:11434/v1" },
      });
      expect(ollamaProvider).toBeInstanceOf(OpenAiCompatibleLlmProvider);
      expect(ollamaProvider.id).toBe("ollama");
      expect(ollamaProvider.baseUrl).toBe("http://127.0.0.1:11434/v1");
    });

    it("blocks Groq calls and rejects external endpoints when selfHostedOnly=true", async () => {
      const groqProvider = new GroqLlmProvider({ selfHostedOnly: true });
      await expect(
        groqProvider.chatCompletion({
          model: "openai/gpt-oss-20b",
          messages: [{ role: "user", content: "hi" }],
        }),
      ).rejects.toMatchObject({
        code: "external_blocked",
        fatal: true,
      });

      const blockedOpenAi = new OpenAiCompatibleLlmProvider({
        provider: "openai",
        baseUrl: "https://api.openai.com/v1",
        selfHostedOnly: true,
      });
      await expect(
        blockedOpenAi.chatCompletion({
          model: "gpt-4o-mini",
          messages: [{ role: "user", content: "hi" }],
        }),
      ).rejects.toBeInstanceOf(LlmProviderError);
    });

    it("clamps oversized maxTokens to provider limits and omits response_format for custom endpoints", async () => {
      let capturedBody: Record<string, unknown> | null = null;
      const customProvider = new OpenAiCompatibleLlmProvider({
        provider: "custom",
        baseUrl: "http://127.0.0.1:9999/v1",
        selfHostedOnly: true,
        fetchFn: async (_url, init) => {
          capturedBody = JSON.parse(String(init?.body || "{}")) as Record<string, unknown>;
          return new Response(
            JSON.stringify({
              model: "corp-sec-model",
              choices: [{ message: { content: '{"findings": []}' }, finish_reason: "stop" }],
              usage: { input_tokens: 15, output_tokens: 5 },
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        },
      });

      const res = await customProvider.chatCompletion({
        model: "corp-sec-model",
        messages: [{ role: "user", content: "scan" }],
        maxTokens: 99_999,
        responseFormat: { type: "json_object" },
      });

      expect(capturedBody).not.toBeNull();
      expect(capturedBody!.max_tokens).toBe(PROVIDER_CAPABILITIES.custom.maxTokensPerRequest);
      expect(capturedBody!.response_format).toBeUndefined();
      expect(res.usage).toEqual({
        promptTokens: 15,
        completionTokens: 5,
        totalTokens: 20,
        reported: true,
      });
    });

    it("routes scanner LLM traffic strictly to the configured self-hosted endpoint and blocks all other hosts", async () => {
      const requestsSeen: Array<{ path: string; model?: string; host?: string }> = [];

      const server = http.createServer((req, res) => {
        let rawBody = "";
        req.on("data", (chunk) => {
          rawBody += chunk;
        });
        req.on("end", () => {
          const parsed = rawBody ? (JSON.parse(rawBody) as { model?: string }) : {};
          requestsSeen.push({
            path: req.url || "",
            model: parsed.model,
            host: req.headers.host,
          });
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              model: parsed.model || "self-hosted-sec-7b",
              choices: [
                {
                  message: {
                    content: JSON.stringify({
                      findings: [
                        {
                          type: "Vulnerability",
                          severity: "HIGH",
                          confidence: "HIGH",
                          description: "Command execution from request input",
                          fileLocation: "src/app.ts",
                          codeSnippet: "exec(req.query.cmd)",
                          lineStart: 2,
                          lineEnd: 2,
                        },
                      ],
                    }),
                  },
                  finish_reason: "stop",
                },
              ],
              usage: { prompt_tokens: 110, completion_tokens: 34, total_tokens: 144 },
            }),
          );
        });
      });

      await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
      const addr = server.address() as AddressInfo;
      const endpointOrigin = `http://127.0.0.1:${addr.port}`;
      const baseUrl = `${endpointOrigin}/v1`;

      // Block ALL outbound HTTP requests to any host outside our configured self-hosted endpoint
      const visitedOrigins: string[] = [];
      globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
        const target =
          typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
        const parsed = new URL(target);
        visitedOrigins.push(parsed.origin);
        if (parsed.origin !== endpointOrigin) {
          throw new Error(`Egress blocked: attempted external connection to ${parsed.origin}`);
        }
        return originalFetch(input, init);
      }) as typeof fetch;

      process.env.AI_PROVIDER = "ollama";
      process.env.AI_BASE_URL = baseUrl;
      process.env.AI_MODEL = "self-hosted-sec-7b";
      process.env.AI_SELF_HOSTED_ONLY = "true";
      delete process.env.GROQ_API_KEY;

      try {
        const { ArmorIQScanner } = await import("@/lib/armor/scanner");
        const localScanner = new ArmorIQScanner();
        const findings = await localScanner.scanPullRequest(
          [
            {
              filename: "src/app.ts",
              patch: "@@ -1,1 +1,2 @@\n const ok = true;\n+exec(req.query.cmd);",
            },
          ],
          [{ description: "Disallow OS command injection" }],
          [],
          [],
          "repo-self-hosted-test",
        );

        expect(requestsSeen).toHaveLength(1);
        expect(requestsSeen[0]!.path).toBe("/v1/chat/completions");
        expect(requestsSeen[0]!.model).toBe("self-hosted-sec-7b");
        expect(visitedOrigins).toEqual([endpointOrigin]);
        expect(findings.some((f) => f.fileLocation === "src/app.ts")).toBe(true);
        expect(localScanner.lastModelUsed).toBe("self-hosted-sec-7b");
        expect(localScanner.lastTokenUsage).toMatchObject({
          promptTokens: 110,
          completionTokens: 34,
          totalTokens: 144,
        });
      } finally {
        await new Promise<void>((resolve) => server.close(() => resolve()));
      }
    });
  });
});
