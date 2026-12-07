/** Shared by detection and cache identity; no provider clients are constructed here. */
export const DEFAULT_SCAN_MODEL = "openai/gpt-oss-20b";
export const SCAN_FALLBACK_MODELS = ["openai/gpt-oss-120b", "qwen/qwen3.6-27b"] as const;
/** Bump whenever the scanner LLM system or user prompt semantics change (#2368). */
export const SCANNER_PROMPT_VERSION = "2026-12-02.1";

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
  return process.env.GROQ_MODEL?.trim() || process.env.AI_MODEL?.trim() || DEFAULT_SCAN_MODEL;
}

export function resolveScanFallbackModels(
  configuredFallbacks?: string,
  primary: string = resolveScanModel(),
): string[] {
  const raw =
    configuredFallbacks !== undefined ? configuredFallbacks : process.env.GROQ_FALLBACK_MODELS;
  if (raw === undefined || raw.trim() === "") {
    return SCAN_FALLBACK_MODELS.filter((model) => model !== primary);
  }
  const seen = new Set<string>([primary]);
  const models: string[] = [];
  for (const part of raw.split(",")) {
    const model = part.trim();
    if (model && !seen.has(model)) {
      seen.add(model);
      models.push(model);
    }
  }
  return models;
}

export function getScanModelChain(configured?: string, configuredFallbacks?: string): string[] {
  const primary = resolveScanModel(configured);
  return [primary, ...resolveScanFallbackModels(configuredFallbacks, primary)];
}

export const DEFAULT_DIFF_FILE_MAX_CHARS = 50_000;
export const DEFAULT_DIFF_CHUNK_MAX_CHARS = 32_000;
export const DEFAULT_DIFF_CHUNK_MAX_TOKENS = 8_000;
export const DEFAULT_SCAN_CHUNK_CONCURRENCY = 3;
export const MAX_SCAN_CHUNK_CONCURRENCY = 10;

function parsePositiveInt(raw: string | undefined, fallback: number): number {
  const n = Number(raw?.trim());
  return Number.isInteger(n) && n > 0 ? n : fallback;
}

export function resolveDiffFileMaxChars(configured?: string): number {
  return parsePositiveInt(
    configured ?? process.env.DIFF_FILE_MAX_CHARS,
    DEFAULT_DIFF_FILE_MAX_CHARS,
  );
}

export function resolveDiffChunkMaxChars(configured?: string): number {
  return parsePositiveInt(
    configured ?? process.env.DIFF_CHUNK_MAX_CHARS,
    DEFAULT_DIFF_CHUNK_MAX_CHARS,
  );
}

export function resolveDiffChunkMaxTokens(configured?: string): number {
  return parsePositiveInt(
    configured ?? process.env.DIFF_CHUNK_MAX_TOKENS,
    DEFAULT_DIFF_CHUNK_MAX_TOKENS,
  );
}

export function resolveScanChunkConcurrency(configured?: string): number {
  const parsed = parsePositiveInt(
    configured ?? process.env.SCAN_CHUNK_CONCURRENCY,
    DEFAULT_SCAN_CHUNK_CONCURRENCY,
  );
  return Math.min(MAX_SCAN_CHUNK_CONCURRENCY, parsed);
}
