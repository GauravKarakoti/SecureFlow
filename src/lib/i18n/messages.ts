import enMessages from "../../../messages/en.json";
import hiMessages from "../../../messages/hi.json";
import esMessages from "../../../messages/es.json";
import arMessages from "../../../messages/ar.json";
import { DEFAULT_LOCALE, normalizeLocale, type Locale } from "./config";
import {
  auditAllLocalesAgainstBase,
  formatSafeMessage,
  type MultiLocaleParityAuditResult,
} from "./interpolation-sanitizer";

export type MessageDictionary = typeof enMessages;
export type TranslationParams = Record<string, string | number>;

export const MESSAGES: Record<Locale, Record<string, unknown>> = {
  en: enMessages as Record<string, unknown>,
  hi: hiMessages as Record<string, unknown>,
  es: esMessages as Record<string, unknown>,
  ar: arMessages as Record<string, unknown>,
};

/**
 * Leaf keys intentionally kept identical to English across locales
 * (language native labels, protocol acronyms, and API route labels).
 */
export const DEFAULT_IDENTICAL_KEY_ALLOWLIST: ReadonlySet<string> = new Set([
  "meta.languages.en",
  "meta.languages.hi",
  "meta.languages.es",
  "meta.languages.ar",
  "nav.api",
  "footer.apiVersion",
]);

export interface LeafCollection {
  orderedKeys: string[];
  stringLeaves: Map<string, string>;
  emptyKeys: string[];
  invalidLeaves: Array<{ key: string; actualType: string }>;
  allLeafTypes: Map<string, string>;
}

export interface CatalogMetrics {
  keyCount: number;
  charCount: number;
  valueUtf8Bytes: number;
  fileUtf8Bytes: number;
  avgBytesPerChar: number;
}

export interface LocaleValidationOptions {
  locale?: string;
  referenceLocale?: string;
  identicalAllowlist?: ReadonlySet<string>;
}

export interface LocaleValidationResult {
  ok: boolean;
  missingKeys: string[];
  extraKeys: string[];
  emptyKeys: string[];
  referenceEmptyKeys: string[];
  typeMismatches: Array<{ key: string; expectedType: string; actualType: string }>;
  placeholderMismatches: Array<{ key: string; expected: string[]; actual: string[] }>;
  untranslatedKeys: string[];
  allowlistedIdenticalKeys: string[];
  keyOrderMismatches: string[];
}

function describeJsonValueType(value: unknown): string {
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  return typeof value;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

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
  return formatSafeMessage(template, params, { escapeHtml: false });
}

/**
 * Formats a localized `{placeholder}` template while HTML-escaping interpolated
 * parameter values to prevent XSS in UI strings.
 */
export function formatSafeIcuMessage(
  template: string,
  params?: TranslationParams,
): string {
  return formatSafeMessage(template, params, { escapeHtml: true });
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
 * Collects all leaf entries from a nested locale JSON object while preserving
 * file key order and recording empty strings or non-string leaf types.
 */
export function collectLeafEntries(
  obj: Record<string, unknown>,
  prefix: string = "",
  target: LeafCollection = {
    orderedKeys: [],
    stringLeaves: new Map<string, string>(),
    emptyKeys: [],
    invalidLeaves: [],
    allLeafTypes: new Map<string, string>(),
  },
): LeafCollection {
  for (const [key, value] of Object.entries(obj)) {
    const path = prefix ? `${prefix}.${key}` : key;
    if (isPlainRecord(value)) {
      const nestedEntries = Object.entries(value);
      if (nestedEntries.length === 0) {
        target.orderedKeys.push(path);
        target.invalidLeaves.push({ key: path, actualType: "empty-object" });
        target.allLeafTypes.set(path, "empty-object");
      } else {
        collectLeafEntries(value, path, target);
      }
    } else if (typeof value === "string") {
      target.orderedKeys.push(path);
      target.stringLeaves.set(path, value);
      target.allLeafTypes.set(path, "string");
      if (value.trim().length === 0) {
        target.emptyKeys.push(path);
      }
    } else {
      const actualType = describeJsonValueType(value);
      target.orderedKeys.push(path);
      target.invalidLeaves.push({ key: path, actualType });
      target.allLeafTypes.set(path, actualType);
    }
  }
  return target;
}

/**
 * Flattens a nested message catalog into sorted string leaf key paths.
 */
export function flattenMessageKeys(obj: Record<string, unknown>, prefix: string = ""): string[] {
  return Array.from(collectLeafEntries(obj, prefix).stringLeaves.keys()).sort();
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
 * Computes UTF-8 byte size vs character count metrics for a message catalog.
 * Helps distinguish natural UTF-8 multi-byte expansion (e.g. Hindi Devanagari)
 * from structural drift such as missing or extra keys.
 */
export function computeCatalogMetrics(
  catalog: Record<string, unknown>,
  rawFileBytes?: number,
): CatalogMetrics {
  const { stringLeaves } = collectLeafEntries(catalog);
  const encoder = new TextEncoder();
  let charCount = 0;
  let valueUtf8Bytes = 0;

  for (const val of stringLeaves.values()) {
    charCount += val.length;
    valueUtf8Bytes += encoder.encode(val).length;
  }

  const fallbackFileBytes = encoder.encode(JSON.stringify(catalog, null, 2)).length;
  return {
    keyCount: stringLeaves.size,
    charCount,
    valueUtf8Bytes,
    fileUtf8Bytes: rawFileBytes ?? fallbackFileBytes,
    avgBytesPerChar: charCount > 0 ? Number((valueUtf8Bytes / charCount).toFixed(2)) : 0,
  };
}

function hasTranslatableLetters(value: string): boolean {
  const stripped = value.replace(/\{[a-zA-Z0-9_]+\}/g, "").trim();
  return /[a-zA-Z]/.test(stripped);
}

/**
 * Compares target translation catalogs against the reference `en.json` catalog
 * for key alignment, empty strings, type mismatches, placeholders, key order,
 * and untranslated strings.
 */
export function validateLocaleCatalog(
  reference: Record<string, unknown>,
  candidate: Record<string, unknown>,
  options: LocaleValidationOptions = {},
): LocaleValidationResult {
  const {
    locale,
    referenceLocale = DEFAULT_LOCALE,
    identicalAllowlist = DEFAULT_IDENTICAL_KEY_ALLOWLIST,
  } = options;

  const refCollected = collectLeafEntries(reference);
  const candCollected = collectLeafEntries(candidate);

  const missingKeys = refCollected.orderedKeys
    .filter((k) => !candCollected.allLeafTypes.has(k))
    .sort();
  const extraKeys = candCollected.orderedKeys
    .filter((k) => !refCollected.allLeafTypes.has(k))
    .sort();

  const referenceEmptyKeys = [...refCollected.emptyKeys].sort();
  const emptyKeys = [...candCollected.emptyKeys].sort();

  const typeMismatches: Array<{ key: string; expectedType: string; actualType: string }> = [];
  for (const key of refCollected.orderedKeys) {
    const expectedType = refCollected.allLeafTypes.get(key) ?? "unknown";
    const actualType = candCollected.allLeafTypes.get(key);
    if (actualType !== undefined && actualType !== expectedType) {
      typeMismatches.push({ key, expectedType, actualType });
    }
  }
  for (const invalid of candCollected.invalidLeaves) {
    if (
      refCollected.allLeafTypes.has(invalid.key) &&
      !typeMismatches.some((m) => m.key === invalid.key)
    ) {
      typeMismatches.push({
        key: invalid.key,
        expectedType: refCollected.allLeafTypes.get(invalid.key) ?? "string",
        actualType: invalid.actualType,
      });
    }
  }

  const placeholderMismatches: Array<{ key: string; expected: string[]; actual: string[] }> = [];
  const untranslatedKeys: string[] = [];
  const allowlistedIdenticalKeys: string[] = [];
  const isNonReference = locale !== undefined && locale !== referenceLocale;

  for (const key of refCollected.orderedKeys) {
    const refVal = refCollected.stringLeaves.get(key);
    const candVal = candCollected.stringLeaves.get(key);
    if (refVal === undefined || candVal === undefined) continue;

    const expected = extractPlaceholders(refVal);
    const actual = extractPlaceholders(candVal);
    if (expected.join(",") !== actual.join(",")) {
      placeholderMismatches.push({ key, expected, actual });
    }

    if (isNonReference && refVal.trim() === candVal.trim() && hasTranslatableLetters(refVal)) {
      if (identicalAllowlist.has(key)) {
        allowlistedIdenticalKeys.push(key);
      } else {
        untranslatedKeys.push(key);
      }
    }
  }

  const commonRefOrder = refCollected.orderedKeys.filter((k) => candCollected.allLeafTypes.has(k));
  const commonCandOrder = candCollected.orderedKeys.filter((k) => refCollected.allLeafTypes.has(k));
  const keyOrderMismatches: string[] = [];
  for (let i = 0; i < Math.min(commonRefOrder.length, commonCandOrder.length); i += 1) {
    if (commonRefOrder[i] !== commonCandOrder[i]) {
      keyOrderMismatches.push(commonCandOrder[i]);
    }
  }

  const ok =
    missingKeys.length === 0 &&
    extraKeys.length === 0 &&
    emptyKeys.length === 0 &&
    referenceEmptyKeys.length === 0 &&
    typeMismatches.length === 0 &&
    placeholderMismatches.length === 0 &&
    untranslatedKeys.length === 0 &&
    keyOrderMismatches.length === 0;

  return {
    ok,
    missingKeys,
    extraKeys,
    emptyKeys,
    referenceEmptyKeys,
    typeMismatches,
    placeholderMismatches,
    untranslatedKeys: untranslatedKeys.sort(),
    allowlistedIdenticalKeys: allowlistedIdenticalKeys.sort(),
    keyOrderMismatches,
  };
}

/**
 * Audits all configured locale catalogs against `DEFAULT_LOCALE` for missing
 * keys, orphan keys, and `{placeholder}` parity mismatches.
 */
export function auditAllLocaleCatalogs(): MultiLocaleParityAuditResult {
  return auditAllLocalesAgainstBase(MESSAGES, DEFAULT_LOCALE);
}
