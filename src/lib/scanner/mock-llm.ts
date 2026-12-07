/**
 * Deterministic LLM mocking utilities for local load testing and benchmarks (#2548).
 *
 * When `MOCK_LLM=true` (or `"1"`), security scanners and verification helpers bypass
 * external Groq/LLM API calls and return empty deterministic findings instead.
 * As a fail-safe, `MOCK_LLM` refuses to activate if `GROQ_API_KEY` matches a live
 * production Groq key format.
 */

const LIVE_GROQ_KEY_PATTERN = /^gsk_[a-zA-Z0-9]{24,}$/;
const MAX_MOCK_LATENCY_MS = 10_000;

/**
 * Return true if mocked LLM responses are enabled via `MOCK_LLM`.
 * Throws when paired with a live-looking `GROQ_API_KEY`.
 */
export function isMockLlmEnabled(
  source: Readonly<Record<string, string | undefined>> = process.env,
): boolean {
  const raw = source.MOCK_LLM?.trim().toLowerCase();
  if (raw !== "true" && raw !== "1") {
    return false;
  }

  const groqKey = source.GROQ_API_KEY?.trim() ?? "";
  if (LIVE_GROQ_KEY_PATTERN.test(groqKey)) {
    throw new Error(
      "Refusing MOCK_LLM=true while a live GROQ_API_KEY is configured. Use a synthetic placeholder key for load testing.",
    );
  }

  return true;
}

/**
 * Optional simulated LLM latency in milliseconds (`MOCK_LLM_LATENCY_MS`, 0..10000).
 */
export function getMockLlmLatencyMs(
  source: Readonly<Record<string, string | undefined>> = process.env,
): number {
  const raw = source.MOCK_LLM_LATENCY_MS?.trim();
  if (!raw) return 0;
  const parsed = Number(raw);
  if (!Number.isFinite(parsed) || parsed <= 0) return 0;
  return Math.min(Math.trunc(parsed), MAX_MOCK_LATENCY_MS);
}

/**
 * Wait for the configured mock LLM latency when > 0ms.
 */
export async function awaitMockLlmLatency(
  source: Readonly<Record<string, string | undefined>> = process.env,
): Promise<void> {
  const latencyMs = getMockLlmLatencyMs(source);
  if (latencyMs > 0) {
    await new Promise((resolve) => setTimeout(resolve, latencyMs));
  }
}
