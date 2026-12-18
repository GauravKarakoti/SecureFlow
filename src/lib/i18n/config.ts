export const SUPPORTED_LOCALES = ["en", "hi", "es", "ar"] as const;

export type Locale = (typeof SUPPORTED_LOCALES)[number];
export type TextDirection = "ltr" | "rtl";

export const DEFAULT_LOCALE: Locale = "en";
export const LOCALE_COOKIE_NAME = "secureflow-locale";
export const LOCALE_STORAGE_KEY = "secureflow-locale";

export const LOCALE_LABELS: Record<Locale, string> = {
  en: "English",
  hi: "हिन्दी (Hindi)",
  es: "Español (Spanish)",
  ar: "العربية (Arabic)",
};

const RTL_LOCALES: ReadonlySet<string> = new Set([
  "ar",
  "arc",
  "dv",
  "fa",
  "ha",
  "he",
  "ku",
  "ps",
  "ur",
  "yi",
]);

export function isRtlLocale(locale: Locale | string | null | undefined): boolean {
  if (typeof locale !== "string") return false;
  const base = locale.trim().toLowerCase().split("-")[0];
  return RTL_LOCALES.has(base);
}

export function getLocaleDirection(locale: Locale | string | null | undefined): TextDirection {
  return isRtlLocale(locale) ? "rtl" : "ltr";
}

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
