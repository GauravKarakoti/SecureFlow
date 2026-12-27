/** Shared by detection and cache identity; no provider clients are constructed here. */
export const DEFAULT_SCAN_MODEL = "openai/gpt-oss-20b";
export const SCAN_FALLBACK_MODELS = [
  "openai/gpt-oss-120b",
  "qwen/qwen3.6-27b",
  "llama-3.3-70b-versatile",
] as const;

/**
 * In-code ordered fallback chains keyed by primary scan model (#2494).
 * Managed centrally in application code rather than environment variables.
 */
export const SCAN_MODEL_FALLBACK_CATALOG: Readonly<Record<string, readonly string[]>> = {
  "openai/gpt-oss-20b": ["openai/gpt-oss-120b", "qwen/qwen3.6-27b", "llama-3.3-70b-versatile"],
  "openai/gpt-oss-120b": ["openai/gpt-oss-20b", "qwen/qwen3.6-27b", "llama-3.3-70b-versatile"],
  "qwen/qwen3.6-27b": ["openai/gpt-oss-20b", "openai/gpt-oss-120b", "llama-3.3-70b-versatile"],
  "llama-3.3-70b-versatile": ["openai/gpt-oss-20b", "openai/gpt-oss-120b", "qwen/qwen3.6-27b"],
  "llama-3.1-8b-instant": ["openai/gpt-oss-20b", "llama-3.3-70b-versatile", "qwen/qwen3.6-27b"],
};

export const DEFAULT_MODEL_UNAVAILABLE_COOLDOWN_MS = 5 * 60_000;
const unavailableModelUntil = new Map<string, number>();

/** Bump whenever the scanner LLM system or user prompt semantics change (#2368, #2725). */
export const SCANNER_PROMPT_VERSION = "2026-12-15.1";

const VALID_GROQ_MODEL_NAME =
  /^[a-z0-9](?:[a-z0-9._:-]*[a-z0-9])?(?:\/[a-z0-9](?:[a-z0-9._:-]*[a-z0-9])?)*$/i;

/** Validate a Groq model identifier (no whitespace, empty segments, or URL schemes). */
export function isValidGroqModelName(model: string): boolean {
  const trimmed = model.trim();
  if (!trimmed || trimmed.length > 128) return false;
  if (/^https?:/i.test(trimmed)) return false;
  return VALID_GROQ_MODEL_NAME.test(trimmed);
}

export function resolveScanModel(configured?: string): string {
  if (configured !== undefined) {
    return configured.trim() || DEFAULT_SCAN_MODEL;
  }
  return process.env.AI_MODEL?.trim() || DEFAULT_SCAN_MODEL;
}

export function resolveScanFallbackModels(
  primary: string = resolveScanModel(),
  explicitFallbacks?: readonly string[],
): string[] {
  const candidates =
    explicitFallbacks !== undefined && explicitFallbacks.length > 0
      ? explicitFallbacks
      : (SCAN_MODEL_FALLBACK_CATALOG[primary] ?? SCAN_FALLBACK_MODELS);

  const seen = new Set<string>([primary]);
  const models: string[] = [];
  for (const raw of candidates) {
    const model = raw.trim();
    if (model && !seen.has(model)) {
      seen.add(model);
      models.push(model);
    }
  }
  return models;
}

export function markScanModelUnavailable(
  model: string,
  cooldownMs: number = DEFAULT_MODEL_UNAVAILABLE_COOLDOWN_MS,
): void {
  const trimmed = model.trim();
  if (!trimmed || cooldownMs <= 0) return;
  unavailableModelUntil.set(trimmed, Date.now() + cooldownMs);
}

export function getUnavailableScanModels(now: number = Date.now()): Set<string> {
  const unavailable = new Set<string>();
  for (const [model, until] of unavailableModelUntil.entries()) {
    if (until > now) {
      unavailable.add(model);
    } else {
      unavailableModelUntil.delete(model);
    }
  }
  return unavailable;
}

export function resetUnavailableScanModels(): void {
  unavailableModelUntil.clear();
}

export function getScanModelChain(
  configuredPrimary?: string,
  explicitFallbacks?: readonly string[],
  unhealthyModels?: ReadonlySet<string>,
): string[] {
  const primary = resolveScanModel(configuredPrimary);
  const fullChain = [primary, ...resolveScanFallbackModels(primary, explicitFallbacks)];
  if (!unhealthyModels || unhealthyModels.size === 0) {
    return fullChain;
  }
  const healthy = fullChain.filter((m) => !unhealthyModels.has(m));
  const degraded = fullChain.filter((m) => unhealthyModels.has(m));
  return [...healthy, ...degraded];
}

export const DEFAULT_DIFF_MAX_CHARS = 250_000;
export const DEFAULT_DIFF_FILE_MAX_CHARS = 50_000;
export const DEFAULT_DIFF_CHUNK_MAX_CHARS = 32_000;
export const DEFAULT_DIFF_CHUNK_MAX_TOKENS = 8_000;
export const DEFAULT_SCAN_CHUNK_CONCURRENCY = 3;
export const MAX_SCAN_CHUNK_CONCURRENCY = 10;
export const DEFAULT_HELPER_CONTEXT_DEPTH = 2;
export const MAX_HELPER_CONTEXT_DEPTH = 5;
export const DEFAULT_HELPER_CONTEXT_MAX_TOKENS = 600;
export const MAX_HELPER_CONTEXT_MAX_TOKENS = 4_000;

function parsePositiveInt(raw: string | number | undefined, fallback: number): number {
  if (typeof raw === "number") {
    return Number.isInteger(raw) && raw > 0 ? raw : fallback;
  }
  const n = Number(raw?.trim());
  return Number.isInteger(n) && n > 0 ? n : fallback;
}

export function resolveHelperContextDepth(configured?: string | number): number {
  if (configured !== undefined) {
    const num = typeof configured === "number" ? configured : Number(String(configured).trim());
    if (Number.isInteger(num) && num >= 0) {
      return Math.min(MAX_HELPER_CONTEXT_DEPTH, num);
    }
  }
  const envVal = process.env.SCAN_HELPER_CONTEXT_DEPTH;
  if (envVal !== undefined) {
    const num = Number(envVal.trim());
    if (Number.isInteger(num) && num >= 0) {
      return Math.min(MAX_HELPER_CONTEXT_DEPTH, num);
    }
  }
  return DEFAULT_HELPER_CONTEXT_DEPTH;
}

export function resolveHelperContextMaxTokens(configured?: string | number): number {
  const parsed = parsePositiveInt(
    configured ?? process.env.SCAN_HELPER_CONTEXT_MAX_TOKENS,
    DEFAULT_HELPER_CONTEXT_MAX_TOKENS,
  );
  return Math.min(MAX_HELPER_CONTEXT_MAX_TOKENS, parsed);
}

export function resolveDiffMaxChars(configured?: string | number): number {
  return parsePositiveInt(
    configured ?? process.env.DIFF_MAX_CHARS ?? process.env.MAX_DIFF_SIZE,
    DEFAULT_DIFF_MAX_CHARS,
  );
}

export function resolveDiffFileMaxChars(configured?: string | number): number {
  return parsePositiveInt(
    configured ?? process.env.DIFF_FILE_MAX_CHARS,
    DEFAULT_DIFF_FILE_MAX_CHARS,
  );
}

export function resolveDiffChunkMaxChars(configured?: string | number): number {
  return parsePositiveInt(
    configured ?? process.env.DIFF_CHUNK_MAX_CHARS,
    DEFAULT_DIFF_CHUNK_MAX_CHARS,
  );
}

export function resolveDiffChunkMaxTokens(configured?: string | number): number {
  return parsePositiveInt(
    configured ?? process.env.DIFF_CHUNK_MAX_TOKENS,
    DEFAULT_DIFF_CHUNK_MAX_TOKENS,
  );
}

export function resolveScanChunkConcurrency(configured?: string | number): number {
  const parsed = parsePositiveInt(
    configured ?? process.env.SCAN_CHUNK_CONCURRENCY,
    DEFAULT_SCAN_CHUNK_CONCURRENCY,
  );
  return Math.min(MAX_SCAN_CHUNK_CONCURRENCY, parsed);
}
