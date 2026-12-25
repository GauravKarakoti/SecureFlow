import Groq from "groq-sdk";
import type { ChatCompletionContentPart } from "groq-sdk/resources/chat/completions";
import {
  DEFAULT_CUSTOM_MODEL,
  DEFAULT_OPENAI_BASE_URL,
  DEFAULT_OLLAMA_BASE_URL,
  DEFAULT_VLLM_BASE_URL,
  isExternalAiDisabled,
  isSelfHostedEndpointUrl,
  normalizeAiUrl,
  resolveAiConfig,
  type AiModelConfig,
  type AiProvider,
} from "./model-config";
import { extractRetryAfterMs } from "@/lib/armor/llm-rate-limit";

export type LlmChatRole = "system" | "user" | "assistant";

export interface LlmChatMessage {
  role: LlmChatRole;
  content: string | Array<Record<string, unknown>>;
}

export interface LlmChatCompletionRequest {
  model: string;
  messages: readonly LlmChatMessage[];
  temperature?: number;
  maxTokens?: number;
  responseFormat?: { type: "json_object" | "text" };
  timeoutMs?: number;
  signal?: AbortSignal;
}

export interface LlmNormalizedUsage {
  promptTokens: number;
  completionTokens: number;
  totalTokens: number;
  reported: boolean;
}

export interface LlmChatCompletionResponse {
  provider: AiProvider;
  model: string;
  content: string;
  usage?: LlmNormalizedUsage;
  finishReason?: string | null;
  raw?: unknown;
}

export interface LlmProviderCapabilities {
  provider: AiProvider;
  maxTokensPerRequest: number;
  recommendedScanMaxTokens: number;
  supportsJsonObjectResponseFormat: boolean;
  supportsCloudFallbackCatalog: boolean;
  isExternalThirdParty: boolean;
  defaultTimeoutMs: number;
}

/**
 * Normalized limits & protocol behavior across all supported AI providers (#3207).
 * Callers inspect these capabilities instead of hardcoding provider-specific checks.
 */
export const PROVIDER_CAPABILITIES: Readonly<Record<AiProvider, LlmProviderCapabilities>> = {
  groq: {
    provider: "groq",
    maxTokensPerRequest: 8192,
    recommendedScanMaxTokens: 3000,
    supportsJsonObjectResponseFormat: true,
    supportsCloudFallbackCatalog: true,
    isExternalThirdParty: true,
    defaultTimeoutMs: 20_000,
  },
  ollama: {
    provider: "ollama",
    maxTokensPerRequest: 4096,
    recommendedScanMaxTokens: 3000,
    supportsJsonObjectResponseFormat: true,
    supportsCloudFallbackCatalog: false,
    isExternalThirdParty: false,
    defaultTimeoutMs: 60_000,
  },
  vllm: {
    provider: "vllm",
    maxTokensPerRequest: 4096,
    recommendedScanMaxTokens: 3000,
    supportsJsonObjectResponseFormat: true,
    supportsCloudFallbackCatalog: false,
    isExternalThirdParty: false,
    defaultTimeoutMs: 60_000,
  },
  openai: {
    provider: "openai",
    maxTokensPerRequest: 4096,
    recommendedScanMaxTokens: 3000,
    supportsJsonObjectResponseFormat: true,
    supportsCloudFallbackCatalog: false,
    isExternalThirdParty: true,
    defaultTimeoutMs: 30_000,
  },
  custom: {
    provider: "custom",
    maxTokensPerRequest: 4096,
    recommendedScanMaxTokens: 3000,
    supportsJsonObjectResponseFormat: false,
    supportsCloudFallbackCatalog: false,
    isExternalThirdParty: false,
    defaultTimeoutMs: 60_000,
  },
};

export type LlmProviderErrorCode =
  | "rate_limit"
  | "timeout"
  | "auth"
  | "bad_request"
  | "model_not_found"
  | "connection"
  | "server"
  | "insufficient_memory"
  | "external_blocked"
  | "unknown";

export class LlmProviderError extends Error {
  public readonly provider: AiProvider;
  public readonly code: LlmProviderErrorCode;
  public readonly status?: number;
  public readonly retryable: boolean;
  public readonly shouldFallbackModel: boolean;
  public readonly fatal: boolean;
  public readonly retryAfterMs?: number;
  public readonly headers?: Record<string, string>;

  constructor(
    message: string,
    options: {
      provider: AiProvider;
      code: LlmProviderErrorCode;
      status?: number;
      retryable?: boolean;
      shouldFallbackModel?: boolean;
      fatal?: boolean;
      retryAfterMs?: number;
      headers?: Record<string, string>;
      nameOverride?: string;
      cause?: unknown;
    },
  ) {
    super(message, options.cause !== undefined ? { cause: options.cause } : undefined);
    this.provider = options.provider;
    this.code = options.code;
    this.status = options.status;
    this.retryable = options.retryable ?? false;
    this.shouldFallbackModel = options.shouldFallbackModel ?? false;
    this.fatal = options.fatal ?? false;
    this.retryAfterMs = options.retryAfterMs;
    this.headers = options.headers;
    this.name =
      options.nameOverride ??
      (options.code === "timeout"
        ? "APIConnectionTimeoutError"
        : options.code === "rate_limit"
          ? "RateLimitError"
          : options.code === "auth"
            ? "AuthenticationError"
            : options.code === "bad_request"
              ? "BadRequestError"
              : "LlmProviderError");
  }
}

export interface LlmProvider {
  readonly id: AiProvider;
  readonly baseUrl?: string;
  readonly capabilities: LlmProviderCapabilities;
  chatCompletion(request: LlmChatCompletionRequest): Promise<LlmChatCompletionResponse>;
}

export interface LlmProviderOptions {
  /** Override fetch implementation cleanly in tests. */
  fetchFn?: typeof fetch;
  /** Override Groq SDK instance cleanly in tests. */
  groqClient?: Groq;
  /** Block any external/third-party host requests (default resolved from AI_SELF_HOSTED_ONLY). */
  selfHostedOnly?: boolean;
  env?: Readonly<Record<string, string | undefined>>;
}

/**
 * Normalizes token usage fields across Groq and heterogeneous OpenAI-compatible servers.
 * Handles both `prompt_tokens` / `completion_tokens` and `input_tokens` / `output_tokens`,
 * computing `totalTokens` when omitted by a self-hosted runtime.
 */
export function normalizeLlmUsage(rawUsage: unknown): LlmNormalizedUsage | undefined {
  if (!rawUsage || typeof rawUsage !== "object" || Array.isArray(rawUsage)) {
    return undefined;
  }

  const u = rawUsage as Record<string, unknown>;
  const rawPrompt =
    typeof u.prompt_tokens === "number"
      ? u.prompt_tokens
      : typeof u.input_tokens === "number"
        ? u.input_tokens
        : undefined;
  const rawCompletion =
    typeof u.completion_tokens === "number"
      ? u.completion_tokens
      : typeof u.output_tokens === "number"
        ? u.output_tokens
        : undefined;
  const rawTotal = typeof u.total_tokens === "number" ? u.total_tokens : undefined;

  if (rawPrompt === undefined && rawCompletion === undefined && rawTotal === undefined) {
    return undefined;
  }

  const promptTokens = Number.isFinite(rawPrompt) ? Math.max(0, Math.floor(rawPrompt!)) : 0;
  const completionTokens = Number.isFinite(rawCompletion)
    ? Math.max(0, Math.floor(rawCompletion!))
    : 0;
  const totalTokens =
    rawTotal !== undefined && Number.isFinite(rawTotal)
      ? Math.max(0, Math.floor(rawTotal))
      : promptTokens + completionTokens;

  return {
    promptTokens,
    completionTokens,
    totalTokens,
    reported: true,
  };
}

function normalizeHeadersToRecord(rawHeaders: unknown): Record<string, string> | undefined {
  if (!rawHeaders || typeof rawHeaders !== "object") return undefined;
  if (typeof (rawHeaders as Headers).forEach === "function") {
    const out: Record<string, string> = {};
    (rawHeaders as Headers).forEach((val, key) => {
      out[key.toLowerCase()] = val;
    });
    return out;
  }
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(rawHeaders as Record<string, unknown>)) {
    if (typeof v === "string") {
      out[k.toLowerCase()] = v;
    }
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

/**
 * Classifies SDK, HTTP, abort/timeout, and OOM failures into a normalized `LlmProviderError`.
 */
export function classifyLlmProviderError(error: unknown, provider: AiProvider): LlmProviderError {
  if (error instanceof LlmProviderError) {
    return error;
  }

  const errObj = (error && typeof error === "object" ? error : {}) as {
    name?: string;
    message?: string;
    status?: number;
    code?: string;
    headers?: unknown;
    fatal?: boolean;
  };

  const message =
    error instanceof Error
      ? error.message
      : typeof errObj.message === "string"
        ? errObj.message
        : String(error || "Unknown LLM provider error");
  const lower = message.toLowerCase();
  const status = typeof errObj.status === "number" ? errObj.status : undefined;
  const headers = normalizeHeadersToRecord(errObj.headers);

  if (
    lower.includes("out of memory") ||
    lower.includes("requires more system memory") ||
    lower.includes("cuda out of memory") ||
    lower.includes("kv cache")
  ) {
    return new LlmProviderError(message, {
      provider,
      code: "insufficient_memory",
      status,
      retryable: false,
      shouldFallbackModel: true,
      fatal: false,
      headers,
      cause: error,
    });
  }

  if (
    error instanceof Groq.APIConnectionTimeoutError ||
    errObj.name === "APIConnectionTimeoutError" ||
    errObj.name === "TimeoutError" ||
    errObj.name === "AbortError" ||
    errObj.code === "ETIMEDOUT" ||
    lower.includes("timed out")
  ) {
    return new LlmProviderError(message, {
      provider,
      code: "timeout",
      status: status ?? 504,
      retryable: true,
      shouldFallbackModel: true,
      fatal: false,
      headers,
      nameOverride: errObj.name === "AbortError" ? "AbortError" : "APIConnectionTimeoutError",
      cause: error,
    });
  }

  if (status === 429 || errObj.name === "RateLimitError") {
    const retryAfterMs = headers ? extractRetryAfterMs(headers, 1) : undefined;
    return new LlmProviderError(message, {
      provider,
      code: "rate_limit",
      status: 429,
      retryable: true,
      shouldFallbackModel: true,
      fatal: false,
      retryAfterMs,
      headers,
      cause: error,
    });
  }

  if (
    status === 401 ||
    status === 403 ||
    errObj.name === "AuthenticationError" ||
    errObj.name === "PermissionDeniedError" ||
    lower.includes("invalid_api_key") ||
    lower.includes("invalid api key") ||
    lower.includes("unauthorized") ||
    lower.includes("insufficient_quota")
  ) {
    return new LlmProviderError(message, {
      provider,
      code: "auth",
      status,
      retryable: false,
      shouldFallbackModel: false,
      fatal: true,
      headers,
      cause: error,
    });
  }

  if (status === 400 || status === 422 || errObj.name === "BadRequestError") {
    return new LlmProviderError(message, {
      provider,
      code: "bad_request",
      status,
      retryable: false,
      shouldFallbackModel: false,
      fatal: true,
      headers,
      cause: error,
    });
  }

  if (
    status === 404 ||
    lower.includes("model_not_found") ||
    lower.includes("model_decommissioned") ||
    lower.includes("model not found")
  ) {
    return new LlmProviderError(message, {
      provider,
      code: "model_not_found",
      status: status ?? 404,
      retryable: false,
      shouldFallbackModel: true,
      fatal: false,
      headers,
      cause: error,
    });
  }

  if (status !== undefined && status >= 500) {
    return new LlmProviderError(message, {
      provider,
      code: "server",
      status,
      retryable: true,
      shouldFallbackModel: true,
      fatal: false,
      headers,
      cause: error,
    });
  }

  if (
    errObj.name === "APIConnectionError" ||
    errObj.code === "ECONNREFUSED" ||
    errObj.code === "ECONNRESET" ||
    errObj.code === "ENOTFOUND"
  ) {
    return new LlmProviderError(message, {
      provider,
      code: "connection",
      retryable: true,
      shouldFallbackModel: true,
      fatal: false,
      headers,
      cause: error,
    });
  }

  return new LlmProviderError(message, {
    provider,
    code: "unknown",
    status,
    retryable: false,
    shouldFallbackModel: false,
    fatal: errObj.fatal === true,
    headers,
    cause: error,
  });
}

function clampMaxTokens(
  requested: number | undefined,
  capabilities: LlmProviderCapabilities,
): number {
  const base =
    typeof requested === "number" && Number.isFinite(requested) && requested > 0
      ? Math.floor(requested)
      : capabilities.recommendedScanMaxTokens;
  return Math.min(base, capabilities.maxTokensPerRequest);
}

/**
 * Default Groq Cloud SDK provider adapter. Preserves existing Groq SDK call semantics,
 * rate-limit headers, timeouts, and mock compatibility in Vitest.
 */
export class GroqLlmProvider implements LlmProvider {
  public readonly id: AiProvider = "groq";
  public readonly baseUrl?: string;
  public readonly capabilities: LlmProviderCapabilities = PROVIDER_CAPABILITIES.groq;
  private readonly selfHostedOnly: boolean;
  private client: Groq | null;
  private readonly apiKey?: string;

  constructor(
    options: {
      apiKey?: string;
      baseUrl?: string;
      groqClient?: Groq;
      selfHostedOnly?: boolean;
    } = {},
  ) {
    this.apiKey = options.apiKey;
    this.baseUrl = options.baseUrl;
    this.client = options.groqClient ?? null;
    this.selfHostedOnly = Boolean(options.selfHostedOnly);
  }

  private getClient(): Groq {
    if (!this.client) {
      this.client = new Groq({
        apiKey: this.apiKey || process.env.GROQ_API_KEY || "dummy-key-for-build",
        ...(this.baseUrl ? { baseURL: this.baseUrl } : {}),
      });
    }
    return this.client;
  }

  async chatCompletion(request: LlmChatCompletionRequest): Promise<LlmChatCompletionResponse> {
    if (this.selfHostedOnly) {
      throw new LlmProviderError(
        "External AI calls are disabled (AI_SELF_HOSTED_ONLY=true): blocked Groq provider request.",
        {
          provider: "groq",
          code: "external_blocked",
          fatal: true,
        },
      );
    }

    const client = this.getClient();
    const maxTokens = clampMaxTokens(request.maxTokens, this.capabilities);

    try {
      const payload = {
        model: request.model,
        messages: request.messages.map((m) => ({
          role: m.role,
          content: m.content as string | ChatCompletionContentPart[],
        })) as unknown as Parameters<Groq["chat"]["completions"]["create"]>[0]["messages"],
        temperature: request.temperature ?? 0.1,
        max_tokens: maxTokens,
        ...(request.responseFormat ? { response_format: request.responseFormat } : {}),
      };
      const requestOptions = {
        ...(request.timeoutMs !== undefined ? { timeout: request.timeoutMs } : {}),
        ...(request.signal !== undefined ? { signal: request.signal } : {}),
      };
      const response =
        Object.keys(requestOptions).length > 0
          ? await client.chat.completions.create(payload, requestOptions)
          : await client.chat.completions.create(payload);

      const completion = response as {
        model?: string;
        choices?: Array<{ message?: { content?: string | null }; finish_reason?: string | null }>;
        usage?: unknown;
      };

      return {
        provider: "groq",
        model: completion.model || request.model,
        content: completion.choices?.[0]?.message?.content || "",
        usage: normalizeLlmUsage(completion.usage),
        finishReason: completion.choices?.[0]?.finish_reason ?? null,
        raw: response,
      };
    } catch (err) {
      throw classifyLlmProviderError(err, "groq");
    }
  }
}

/**
 * OpenAI-compatible HTTP provider adapter for Ollama, vLLM, self-hosted gateways,
 * and private/on-prem endpoints exposing `/v1/chat/completions`.
 */
export class OpenAiCompatibleLlmProvider implements LlmProvider {
  public readonly id: AiProvider;
  public readonly baseUrl: string;
  public readonly capabilities: LlmProviderCapabilities;
  private readonly apiKey?: string;
  private readonly selfHostedOnly: boolean;
  private readonly fetchFn: typeof fetch;
  private readonly allowedOrigin: string;

  constructor(options: {
    provider: Exclude<AiProvider, "groq">;
    baseUrl: string;
    apiKey?: string;
    selfHostedOnly?: boolean;
    fetchFn?: typeof fetch;
  }) {
    this.id = options.provider;
    this.baseUrl = normalizeAiUrl(options.baseUrl);
    this.capabilities = PROVIDER_CAPABILITIES[options.provider];
    this.apiKey = options.apiKey;
    this.selfHostedOnly = Boolean(options.selfHostedOnly);
    this.fetchFn = options.fetchFn ?? globalThis.fetch;

    let parsedBase: URL;
    try {
      parsedBase = new URL(this.baseUrl);
    } catch {
      throw new LlmProviderError(`Invalid OpenAI-compatible base URL: "${this.baseUrl}"`, {
        provider: this.id,
        code: "bad_request",
        fatal: true,
      });
    }
    this.allowedOrigin = parsedBase.origin;
  }

  private assertTargetHostAllowed(targetUrl: URL): void {
    if (targetUrl.origin !== this.allowedOrigin) {
      throw new LlmProviderError(
        `Blocked request to unexpected host "${targetUrl.origin}" (configured: "${this.allowedOrigin}").`,
        {
          provider: this.id,
          code: "external_blocked",
          fatal: true,
        },
      );
    }

    if (this.selfHostedOnly && !isSelfHostedEndpointUrl(this.baseUrl)) {
      throw new LlmProviderError(
        `External AI host "${targetUrl.origin}" is blocked when AI_SELF_HOSTED_ONLY=true.`,
        {
          provider: this.id,
          code: "external_blocked",
          fatal: true,
        },
      );
    }
  }

  async chatCompletion(request: LlmChatCompletionRequest): Promise<LlmChatCompletionResponse> {
    const baseWithSlash = this.baseUrl.endsWith("/") ? this.baseUrl : `${this.baseUrl}/`;
    const targetUrl = new URL("chat/completions", baseWithSlash);
    this.assertTargetHostAllowed(targetUrl);

    const maxTokens = clampMaxTokens(request.maxTokens, this.capabilities);
    const body: Record<string, unknown> = {
      model: request.model,
      messages: request.messages.map((m) => ({
        role: m.role,
        content: m.content,
      })),
      temperature: request.temperature ?? 0.1,
      max_tokens: maxTokens,
      stream: false,
    };

    if (request.responseFormat && this.capabilities.supportsJsonObjectResponseFormat) {
      body.response_format = request.responseFormat;
    }

    const headers: Record<string, string> = {
      "Content-Type": "application/json",
    };
    if (this.apiKey && this.apiKey.trim()) {
      headers.Authorization = `Bearer ${this.apiKey.trim()}`;
    }

    const timeoutMs = request.timeoutMs ?? this.capabilities.defaultTimeoutMs;
    const timeoutController = new AbortController();
    const timer = setTimeout(() => timeoutController.abort(), timeoutMs);

    const onExternalAbort = () => timeoutController.abort(request.signal?.reason);
    request.signal?.addEventListener("abort", onExternalAbort, { once: true });

    try {
      const response = await this.fetchFn(targetUrl.toString(), {
        method: "POST",
        headers,
        body: JSON.stringify(body),
        signal: timeoutController.signal,
        // Never silently follow redirects from the configured endpoint to an external host
        redirect: "error",
      });

      const responseHeaders = normalizeHeadersToRecord(response.headers);

      if (!response.ok) {
        let errorDetail = `HTTP ${response.status} ${response.statusText}`.trim();
        try {
          const text = await response.text();
          if (text) errorDetail = text.slice(0, 500);
        } catch {
          // Keep HTTP status summary
        }
        throw classifyLlmProviderError(
          Object.assign(new Error(errorDetail), {
            status: response.status,
            headers: responseHeaders,
          }),
          this.id,
        );
      }

      const payload = (await response.json()) as {
        model?: string;
        choices?: Array<{
          message?: { content?: string | null };
          text?: string | null;
          finish_reason?: string | null;
        }>;
        usage?: unknown;
      };

      const content = payload.choices?.[0]?.message?.content ?? payload.choices?.[0]?.text ?? "";

      return {
        provider: this.id,
        model: payload.model || request.model,
        content,
        usage: normalizeLlmUsage(payload.usage),
        finishReason: payload.choices?.[0]?.finish_reason ?? null,
        raw: payload,
      };
    } catch (err) {
      throw classifyLlmProviderError(err, this.id);
    } finally {
      clearTimeout(timer);
      request.signal?.removeEventListener("abort", onExternalAbort);
    }
  }
}

/**
 * Instantiates the configured `LlmProvider` adapter from validated `AiModelConfig`
 * (or environment variables when omitted).
 */
export function createLlmProvider(
  config?: AiModelConfig,
  options: LlmProviderOptions = {},
): LlmProvider {
  const env = options.env ?? process.env;
  const resolved = config ?? resolveAiConfig(env);
  const selfHostedOnly =
    options.selfHostedOnly ?? resolved.selfHostedOnly ?? isExternalAiDisabled(env);

  if (resolved.provider === "groq") {
    return new GroqLlmProvider({
      apiKey: resolved.apiKey,
      baseUrl: resolved.baseUrl,
      groqClient: options.groqClient,
      selfHostedOnly,
    });
  }

  const defaultBaseUrl =
    resolved.provider === "ollama"
      ? DEFAULT_OLLAMA_BASE_URL
      : resolved.provider === "vllm"
        ? DEFAULT_VLLM_BASE_URL
        : resolved.provider === "openai"
          ? DEFAULT_OPENAI_BASE_URL
          : DEFAULT_CUSTOM_MODEL;

  const baseUrl = resolved.baseUrl || defaultBaseUrl;

  return new OpenAiCompatibleLlmProvider({
    provider: resolved.provider,
    baseUrl,
    apiKey: resolved.apiKey,
    selfHostedOnly,
    fetchFn: options.fetchFn,
  });
}
