/**
 * Shared timezone resolution, validation, and option list (#2590).
 *
 * When a user's preference is `null` or `"auto"`, dates resolve against the
 * browser's detected IANA timezone via `Intl.DateTimeFormat().resolvedOptions().timeZone`.
 */

export const AUTO_TIMEZONE = "auto";

export interface TimezoneOption {
  value: string;
  label: string;
}

export const COMMON_TIMEZONES: readonly TimezoneOption[] = [
  { value: "UTC", label: "UTC (Coordinated Universal Time)" },
  { value: "America/New_York", label: "America/New_York (Eastern Time)" },
  { value: "America/Chicago", label: "America/Chicago (Central Time)" },
  { value: "America/Denver", label: "America/Denver (Mountain Time)" },
  { value: "America/Los_Angeles", label: "America/Los_Angeles (Pacific Time)" },
  { value: "America/Sao_Paulo", label: "America/Sao_Paulo (Brasilia Time)" },
  { value: "Europe/London", label: "Europe/London (GMT/BST)" },
  { value: "Europe/Paris", label: "Europe/Paris (Central European Time)" },
  { value: "Europe/Berlin", label: "Europe/Berlin (Central European Time)" },
  { value: "Asia/Dubai", label: "Asia/Dubai (Gulf Standard Time)" },
  { value: "Asia/Kolkata", label: "Asia/Kolkata (India Standard Time)" },
  { value: "Asia/Singapore", label: "Asia/Singapore (Singapore Time)" },
  { value: "Asia/Shanghai", label: "Asia/Shanghai (China Standard Time)" },
  { value: "Asia/Tokyo", label: "Asia/Tokyo (Japan Standard Time)" },
  { value: "Australia/Sydney", label: "Australia/Sydney (Australian Eastern Time)" },
  { value: "Pacific/Auckland", label: "Pacific/Auckland (New Zealand Time)" },
];

export function isValidTimeZone(tz: string | null | undefined): boolean {
  if (!tz || typeof tz !== "string") return false;
  const trimmed = tz.trim();
  if (!trimmed) return false;
  if (trimmed === AUTO_TIMEZONE) return true;

  try {
    new Intl.DateTimeFormat("en-US", { timeZone: trimmed });
    return true;
  } catch {
    return false;
  }
}

export function normalizePreferredTimezone(raw: string | null | undefined): string | null {
  if (!raw || typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed === AUTO_TIMEZONE) return null;
  return isValidTimeZone(trimmed) ? trimmed : null;
}

export function getBrowserTimeZone(): string {
  try {
    const resolved = Intl.DateTimeFormat().resolvedOptions().timeZone;
    if (resolved && isValidTimeZone(resolved)) {
      return resolved;
    }
  } catch {
    // Fallback below
  }
  return "UTC";
}

export function resolveEffectiveTimeZone(preferredTimezone?: string | null): string {
  const normalized = normalizePreferredTimezone(preferredTimezone);
  if (normalized) return normalized;
  return getBrowserTimeZone();
}

export function getAllSupportedTimeZones(): string[] {
  const seen = new Set<string>(COMMON_TIMEZONES.map((opt) => opt.value));
  try {
    const supportedValuesOf = (Intl as unknown as { supportedValuesOf?: (key: string) => string[] })
      .supportedValuesOf;
    if (typeof supportedValuesOf === "function") {
      for (const tz of supportedValuesOf("timeZone")) {
        seen.add(tz);
      }
    }
  } catch {
    // Use COMMON_TIMEZONES fallback
  }
  return Array.from(seen);
}
