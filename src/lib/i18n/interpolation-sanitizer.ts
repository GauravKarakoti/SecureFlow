export interface SafeFormatOptions {
  escapeHtml?: boolean;
}

export interface LocaleParityIssue {
  locale: string;
  missingKeys: string[];
  extraKeys: string[];
  placeholderMismatches: Array<{
    key: string;
    expected: string[];
    actual: string[];
  }>;
}

export interface MultiLocaleParityAuditResult {
  valid: boolean;
  baseLocale: string;
  locales: LocaleParityIssue[];
}

/**
 * Escapes HTML special characters in interpolated values (`&`, `<`, `>`, `"`, `'`)
 * to prevent XSS when rendering localized templates.
 */
export function escapeHtmlInterpolationValue(value: string | number): string {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/**
 * Formats a localized `{placeholder}` template, optionally escaping interpolated
 * parameter values for safe HTML rendering.
 */
export function formatSafeMessage(
  template: string,
  params?: Record<string, string | number>,
  options: SafeFormatOptions = {},
): string {
  if (!params) return template;
  const shouldEscape = options.escapeHtml ?? true;

  return template.replace(/\{([a-zA-Z0-9_]+)\}/g, (match, token: string) => {
    if (!(token in params)) return match;
    const raw = params[token]!;
    return shouldEscape ? escapeHtmlInterpolationValue(raw) : String(raw);
  });
}

function flattenLeaves(
  obj: Record<string, unknown>,
  prefix = "",
  out: Map<string, string> = new Map(),
): Map<string, string> {
  for (const [k, v] of Object.entries(obj)) {
    const key = prefix ? `${prefix}.${k}` : k;
    if (typeof v === "string") {
      out.set(key, v);
    } else if (v && typeof v === "object" && !Array.isArray(v)) {
      flattenLeaves(v as Record<string, unknown>, key, out);
    }
  }
  return out;
}

function extractTokens(template: string): string[] {
  const matches = template.match(/\{([a-zA-Z0-9_]+)\}/g) ?? [];
  return Array.from(new Set(matches.map((m) => m.slice(1, -1)))).sort();
}

/**
 * Audits all locale message catalogs against the canonical `baseLocale`
 * for missing keys, orphan extra keys, and `{placeholder}` parity mismatches.
 */
export function auditAllLocalesAgainstBase(
  catalogs: Record<string, Record<string, unknown>>,
  baseLocale = "en",
): MultiLocaleParityAuditResult {
  const baseCatalog = catalogs[baseLocale] ?? {};
  const baseLeaves = flattenLeaves(baseCatalog);
  const locales: LocaleParityIssue[] = [];

  for (const [locale, catalog] of Object.entries(catalogs)) {
    if (locale === baseLocale) continue;
    const targetLeaves = flattenLeaves(catalog);

    const missingKeys: string[] = [];
    const extraKeys: string[] = [];
    const placeholderMismatches: LocaleParityIssue["placeholderMismatches"] = [];

    for (const [key, baseVal] of baseLeaves.entries()) {
      const targetVal = targetLeaves.get(key);
      if (targetVal === undefined) {
        missingKeys.push(key);
        continue;
      }
      const expectedTokens = extractTokens(baseVal);
      const actualTokens = extractTokens(targetVal);
      if (expectedTokens.join(",") !== actualTokens.join(",")) {
        placeholderMismatches.push({
          key,
          expected: expectedTokens,
          actual: actualTokens,
        });
      }
    }

    for (const key of targetLeaves.keys()) {
      if (!baseLeaves.has(key)) {
        extraKeys.push(key);
      }
    }

    missingKeys.sort();
    extraKeys.sort();

    if (
      missingKeys.length > 0 ||
      extraKeys.length > 0 ||
      placeholderMismatches.length > 0
    ) {
      locales.push({
        locale,
        missingKeys,
        extraKeys,
        placeholderMismatches,
      });
    }
  }

  return {
    valid: locales.length === 0,
    baseLocale,
    locales,
  };
}
