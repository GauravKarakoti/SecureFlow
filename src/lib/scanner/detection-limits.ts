/** Shared by detection and cache identity; no provider clients are constructed here. */
export const DEFAULT_SCAN_MODEL = "openai/gpt-oss-20b";
export const SCAN_FALLBACK_MODELS = ["openai/gpt-oss-120b", "qwen/qwen3.6-27b"] as const;
/** Bump whenever the scanner LLM system or user prompt semantics change (#2368). */
export const SCANNER_PROMPT_VERSION = "2026-12-02.1";

export function resolveScanModel(configured: string | undefined = process.env.AI_MODEL): string {
  return configured?.trim() || DEFAULT_SCAN_MODEL;
}

export function getScanModelChain(configured?: string): string[] {
  const primary = resolveScanModel(configured);
  return [primary, ...SCAN_FALLBACK_MODELS.filter((model) => model !== primary)];
}

export const DEFAULT_DIFF_FILE_MAX_CHARS = 50_000;
export const DEFAULT_DIFF_CHUNK_MAX_CHARS = 32_000;

export function resolveDiffFileMaxChars(configured?: string): number {
  const n = Number((configured ?? process.env.DIFF_FILE_MAX_CHARS)?.trim());
  return Number.isInteger(n) && n > 0 ? n : DEFAULT_DIFF_FILE_MAX_CHARS;
}

export function resolveDiffChunkMaxChars(configured?: string): number {
  const n = Number((configured ?? process.env.DIFF_CHUNK_MAX_CHARS)?.trim());
  return Number.isInteger(n) && n > 0 ? n : DEFAULT_DIFF_CHUNK_MAX_CHARS;
}
