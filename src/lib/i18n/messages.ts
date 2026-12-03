import enMessages from "../../../messages/en.json";
import hiMessages from "../../../messages/hi.json";
import esMessages from "../../../messages/es.json";
import { DEFAULT_LOCALE, normalizeLocale, type Locale } from "./config";

export type MessageDictionary = typeof enMessages;
export type TranslationParams = Record<string, string | number>;

export const MESSAGES: Record<Locale, Record<string, unknown>> = {
  en: enMessages as Record<string, unknown>,
  hi: hiMessages as Record<string, unknown>,
  es: esMessages as Record<string, unknown>,
};

/**
 * Resolves a dot-separated key inside a nested JSON message object.
 */
export function getMessageValue(
  dictionary: Record<string, unknown> | undefined,
  key: string,
): string | undefined {
  if (!dictionary || !key) return undefined;
  const parts = key.split(".");
  let current: unknown = dictionary;
  for (const part of parts) {
    if (current && typeof current === "object" && part in (current as Record<string, unknown>)) {
      current = (current as Record<string, unknown>)[part];
    } else {
      return undefined;
    }
  }
  return typeof current === "string" && current.length > 0 ? current : undefined;
}

/**
 * Substitutes `{placeholder}` tokens in a localized message template.
 */
export function formatMessage(template: string, params?: TranslationParams): string {
  if (!params) return template;
  return template.replace(/\{([a-zA-Z0-9_]+)\}/g, (match, token: string) => {
    return token in params ? String(params[token]) : match;
  });
}

/**
 * Translates a dot-separated key for the requested locale, falling back to
 * English (`en`) whenever a key is absent or empty in the target locale.
 */
export function translate(
  locale: Locale | string | null | undefined,
  key: string,
  params?: TranslationParams,
): string {
  const normalized = normalizeLocale(locale);
  const localized = getMessageValue(MESSAGES[normalized], key);
  const fallback = localized ?? getMessageValue(MESSAGES[DEFAULT_LOCALE], key);
  if (fallback === undefined) return key;
  return formatMessage(fallback, params);
}

/**
 * Creates a translator function, optionally scoped to a namespace prefix.
 */
export function createTranslator(locale: Locale | string | null | undefined, namespace?: string) {
  return (key: string, params?: TranslationParams): string => {
    const fullKey = namespace ? `${namespace}.${key}` : key;
    return translate(locale, fullKey, params);
  };
}

/**
 * Flattens a nested message catalog into sorted leaf key paths.
 */
export function flattenMessageKeys(obj: Record<string, unknown>, prefix: string = ""): string[] {
  const keys: string[] = [];
  for (const [key, value] of Object.entries(obj)) {
    const path = prefix ? `${prefix}.${key}` : key;
    if (value && typeof value === "object" && !Array.isArray(value)) {
      keys.push(...flattenMessageKeys(value as Record<string, unknown>, path));
    } else if (typeof value === "string") {
      keys.push(path);
    }
  }
  return keys.sort();
}

/**
 * Extracts `{placeholder}` variable names from a message template.
 */
export function extractPlaceholders(template: string): string[] {
  const matches = new Set<string>();
  const regex = /\{([a-zA-Z0-9_]+)\}/g;
  let match: RegExpExecArray | null;
  while ((match = regex.exec(template)) !== null) {
    matches.add(match[1]);
  }
  return Array.from(matches).sort();
}

/**
 * Compares target translation catalogs against the reference `en.json` catalog.
 */
export function validateLocaleCatalog(
  reference: Record<string, unknown>,
  candidate: Record<string, unknown>,
): {
  missingKeys: string[];
  extraKeys: string[];
  placeholderMismatches: Array<{ key: string; expected: string[]; actual: string[] }>;
} {
  const refKeys = flattenMessageKeys(reference);
  const candidateKeys = new Set(flattenMessageKeys(candidate));
  const refKeySet = new Set(refKeys);

  const missingKeys = refKeys.filter((k) => !candidateKeys.has(k));
  const extraKeys = Array.from(candidateKeys).filter((k) => !refKeySet.has(k));
  const placeholderMismatches: Array<{ key: string; expected: string[]; actual: string[] }> = [];

  for (const key of refKeys) {
    if (!candidateKeys.has(key)) continue;
    const expected = extractPlaceholders(getMessageValue(reference, key) || "");
    const actual = extractPlaceholders(getMessageValue(candidate, key) || "");
    if (expected.join(",") !== actual.join(",")) {
      placeholderMismatches.push({ key, expected, actual });
    }
  }

  return { missingKeys, extraKeys, placeholderMismatches };
}
