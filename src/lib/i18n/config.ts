export const SUPPORTED_LOCALES = ["en", "hi", "es"] as const;

export type Locale = (typeof SUPPORTED_LOCALES)[number];

export const DEFAULT_LOCALE: Locale = "en";
export const LOCALE_COOKIE_NAME = "secureflow-locale";
export const LOCALE_STORAGE_KEY = "secureflow-locale";

export const LOCALE_LABELS: Record<Locale, string> = {
  en: "English",
  hi: "हिन्दी (Hindi)",
  es: "Español (Spanish)",
};

export function isSupportedLocale(value: unknown): value is Locale {
  return (
    typeof value === "string" &&
    (SUPPORTED_LOCALES as readonly string[]).includes(value.trim().toLowerCase())
  );
}

export function normalizeLocale(value: unknown): Locale {
  if (typeof value !== "string") return DEFAULT_LOCALE;
  const candidate = value.trim().toLowerCase().split("-")[0];
  return isSupportedLocale(candidate) ? candidate : DEFAULT_LOCALE;
}
