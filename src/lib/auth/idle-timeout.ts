export const DEFAULT_SESSION_IDLE_TIMEOUT_SECONDS = 30 * 60; // 30 minutes
export const DEFAULT_SESSION_IDLE_WARNING_SECONDS = 60; // 60 seconds
export const MIN_SESSION_IDLE_TIMEOUT_SECONDS = 10;

export interface IdleTimeoutConfig {
  idleTimeoutSeconds: number;
  warningSeconds: number;
  idleTimeoutMs: number;
  warningDurationMs: number;
}

function parsePositiveSeconds(raw: string | undefined): number | null {
  if (!raw || raw.trim() === "") return null;
  const parsed = Number(raw.trim());
  if (!Number.isInteger(parsed) || parsed <= 0) return null;
  return parsed;
}

/**
 * Resolves session idle timeout and pre-signout warning durations from
 * environment variables with safe defaults and bounds clamping.
 */
export function resolveIdleTimeoutConfig(
  source: Record<string, string | undefined> = process.env,
): IdleTimeoutConfig {
  const configuredTimeout =
    parsePositiveSeconds(source.SESSION_IDLE_TIMEOUT_SECONDS) ??
    parsePositiveSeconds(source.NEXT_PUBLIC_SESSION_IDLE_TIMEOUT_SECONDS);

  const idleTimeoutSeconds =
    configuredTimeout !== null && configuredTimeout >= MIN_SESSION_IDLE_TIMEOUT_SECONDS
      ? configuredTimeout
      : DEFAULT_SESSION_IDLE_TIMEOUT_SECONDS;

  const configuredWarning =
    parsePositiveSeconds(source.SESSION_IDLE_WARNING_SECONDS) ??
    parsePositiveSeconds(source.NEXT_PUBLIC_SESSION_IDLE_WARNING_SECONDS);

  const rawWarningSeconds = configuredWarning ?? DEFAULT_SESSION_IDLE_WARNING_SECONDS;
  // Keep warning strictly shorter than total idle duration so active time always remains.
  const maxWarningSeconds = Math.max(1, Math.floor(idleTimeoutSeconds / 2));
  const warningSeconds = Math.min(rawWarningSeconds, maxWarningSeconds);

  return {
    idleTimeoutSeconds,
    warningSeconds,
    idleTimeoutMs: idleTimeoutSeconds * 1000,
    warningDurationMs: warningSeconds * 1000,
  };
}
