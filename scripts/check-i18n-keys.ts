import fs from "node:fs";
import path from "node:path";
import { DEFAULT_LOCALE, SUPPORTED_LOCALES } from "../src/lib/i18n/config";
import {
  collectLeafEntries,
  computeCatalogMetrics,
  validateLocaleCatalog,
  type CatalogMetrics,
  type LocaleValidationResult,
} from "../src/lib/i18n/messages";

export interface SourceKeyReference {
  file: string;
  key: string;
}

export interface LocaleAuditEntry {
  locale: string;
  file: string;
  metrics: CatalogMetrics;
  validation: LocaleValidationResult | null;
  parseError?: string;
}

export interface I18nAuditReport {
  ok: boolean;
  referenceLocale: string;
  missingLocaleFiles: string[];
  unregisteredLocaleFiles: string[];
  referenceErrors: string[];
  missingSourceKeys: SourceKeyReference[];
  locales: LocaleAuditEntry[];
}

function collectSourceFiles(dir: string, acc: string[] = []): string[] {
  if (!fs.existsSync(dir)) return acc;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      collectSourceFiles(fullPath, acc);
    } else if (/\.(ts|tsx)$/.test(entry.name) && !/\.test\.(ts|tsx)$/.test(entry.name)) {
      acc.push(fullPath);
    }
  }
  return acc;
}

/**
 * Extracts static translation keys referenced via `useTranslations("ns")` /
 * `getTranslations("ns")` + `t("key")` across `src/` so missing catalog keys
 * are caught before build time.
 */
export function findMissingSourceTranslationKeys(
  srcDir: string,
  referenceKeys: ReadonlySet<string>,
): SourceKeyReference[] {
  const missing: SourceKeyReference[] = [];
  const sourceFiles = collectSourceFiles(srcDir);

  for (const filePath of sourceFiles) {
    const content = fs.readFileSync(filePath, "utf8");
    if (!content.includes("useTranslations") && !content.includes("getTranslations")) {
      continue;
    }

    const namespaces = Array.from(
      content.matchAll(/(?:useTranslations|getTranslations)\(\s*["']([a-zA-Z0-9_.-]+)["']\s*\)/g),
      (match) => match[1],
    );
    const defaultNamespace =
      namespaces.length > 0 && new Set(namespaces).size === 1 ? namespaces[0] : "";

    const tCalls = content.matchAll(/\bt\(\s*["']([a-zA-Z0-9_.-]+)["']/g);
    for (const match of tCalls) {
      const rawKey = match[1];
      const fullKey = defaultNamespace ? `${defaultNamespace}.${rawKey}` : rawKey;
      if (!referenceKeys.has(fullKey)) {
        missing.push({
          file: path.relative(process.cwd(), filePath).replaceAll("\\", "/"),
          key: fullKey,
        });
      }
    }
  }

  return missing;
}

/**
 * Audits all localization catalogs under `messages/` against `en.json`, checks
 * `SUPPORTED_LOCALES` parity, flags untranslated/empty/extra/mismatched keys,
 * and reports per-locale UTF-8 byte & character telemetry.
 */
export function auditI18nCatalogs({
  messagesDir = path.resolve(process.cwd(), "messages"),
  srcDir = path.resolve(process.cwd(), "src"),
  supportedLocales = SUPPORTED_LOCALES as readonly string[],
  referenceLocale = DEFAULT_LOCALE,
  identicalAllowlist,
}: {
  messagesDir?: string;
  srcDir?: string;
  supportedLocales?: readonly string[];
  referenceLocale?: string;
  identicalAllowlist?: ReadonlySet<string>;
} = {}): I18nAuditReport {
  const referenceFile = `${referenceLocale}.json`;
  const referencePath = path.join(messagesDir, referenceFile);

  if (!fs.existsSync(referencePath)) {
    return {
      ok: false,
      referenceLocale,
      missingLocaleFiles: [referenceFile],
      unregisteredLocaleFiles: [],
      referenceErrors: [`Reference translation catalog missing: messages/${referenceFile}`],
      missingSourceKeys: [],
      locales: [],
    };
  }

  let referenceRaw: string;
  let reference: Record<string, unknown>;
  try {
    referenceRaw = fs.readFileSync(referencePath, "utf8");
    reference = JSON.parse(referenceRaw) as Record<string, unknown>;
  } catch (err) {
    return {
      ok: false,
      referenceLocale,
      missingLocaleFiles: [],
      unregisteredLocaleFiles: [],
      referenceErrors: [
        `Invalid JSON in ${referenceFile}: ${err instanceof Error ? err.message : String(err)}`,
      ],
      missingSourceKeys: [],
      locales: [],
    };
  }

  const refCollected = collectLeafEntries(reference);
  const referenceErrors: string[] = [];
  for (const emptyKey of refCollected.emptyKeys) {
    referenceErrors.push(`Empty translation value in ${referenceFile}: "${emptyKey}"`);
  }
  for (const invalid of refCollected.invalidLeaves) {
    referenceErrors.push(
      `Invalid non-string leaf in ${referenceFile} at "${invalid.key}" (${invalid.actualType})`,
    );
  }

  const diskJsonFiles = fs
    .readdirSync(messagesDir)
    .filter((file) => file.endsWith(".json"))
    .sort();
  const expectedFiles = new Set(supportedLocales.map((loc) => `${loc}.json`));
  const diskFileSet = new Set(diskJsonFiles);

  const missingLocaleFiles = Array.from(expectedFiles)
    .filter((f) => !diskFileSet.has(f))
    .sort();
  const unregisteredLocaleFiles = diskJsonFiles.filter((f) => !expectedFiles.has(f)).sort();

  const refMetrics = computeCatalogMetrics(reference, Buffer.byteLength(referenceRaw, "utf8"));
  const locales: LocaleAuditEntry[] = [
    {
      locale: referenceLocale,
      file: referenceFile,
      metrics: refMetrics,
      validation: null,
    },
  ];

  let hasLocaleFailures = false;
  for (const file of diskJsonFiles) {
    if (file === referenceFile) continue;
    const locale = file.replace(/\.json$/, "");
    const fullPath = path.join(messagesDir, file);
    const raw = fs.readFileSync(fullPath, "utf8");

    try {
      const candidate = JSON.parse(raw) as Record<string, unknown>;
      const metrics = computeCatalogMetrics(candidate, Buffer.byteLength(raw, "utf8"));
      const validation = validateLocaleCatalog(reference, candidate, {
        locale,
        referenceLocale,
        identicalAllowlist,
      });
      if (!validation.ok) {
        hasLocaleFailures = true;
      }
      locales.push({ locale, file, metrics, validation });
    } catch (err) {
      hasLocaleFailures = true;
      locales.push({
        locale,
        file,
        metrics: {
          keyCount: 0,
          charCount: 0,
          valueUtf8Bytes: 0,
          fileUtf8Bytes: Buffer.byteLength(raw, "utf8"),
          avgBytesPerChar: 0,
        },
        validation: null,
        parseError: err instanceof Error ? err.message : String(err),
      });
    }
  }

  const missingSourceKeys = findMissingSourceTranslationKeys(
    srcDir,
    new Set(refCollected.stringLeaves.keys()),
  );

  const ok =
    missingLocaleFiles.length === 0 &&
    unregisteredLocaleFiles.length === 0 &&
    referenceErrors.length === 0 &&
    missingSourceKeys.length === 0 &&
    !hasLocaleFailures;

  return {
    ok,
    referenceLocale,
    missingLocaleFiles,
    unregisteredLocaleFiles,
    referenceErrors,
    missingSourceKeys,
    locales,
  };
}

function formatAuditReport(report: I18nAuditReport): void {
  console.log("\nLocale Alignment & Size Audit");
  console.log("-----------------------------");
  for (const entry of report.locales) {
    const status = entry.parseError
      ? "ERROR (invalid JSON)"
      : entry.validation === null
        ? "REFERENCE"
        : entry.validation.ok
          ? "PASS"
          : "FAIL";
    const allowCount = entry.validation?.allowlistedIdenticalKeys.length ?? 0;
    console.log(
      `- ${entry.file} (${entry.locale}): ${entry.metrics.keyCount} keys | ${entry.metrics.charCount} chars | ${entry.metrics.valueUtf8Bytes} value UTF-8 bytes (${entry.metrics.avgBytesPerChar} B/char) | ${entry.metrics.fileUtf8Bytes} file bytes | allowlisted identical: ${allowCount} | ${status}`,
    );
  }
  console.log(
    "Note: UTF-8 file size varies across scripts (e.g. Hindi Devanagari encodes ~3 bytes/char vs 1 byte ASCII) even when keys and character counts match.\n",
  );

  for (const err of report.referenceErrors) {
    console.error(`❌ ${err}`);
  }
  for (const missingFile of report.missingLocaleFiles) {
    console.error(
      `❌ Locale declared in SUPPORTED_LOCALES is missing catalog file: messages/${missingFile}`,
    );
  }
  for (const extraFile of report.unregisteredLocaleFiles) {
    console.error(`❌ Catalog file messages/${extraFile} is not registered in SUPPORTED_LOCALES`);
  }

  for (const entry of report.locales) {
    if (entry.parseError) {
      console.error(`❌ ${entry.file} failed JSON parsing: ${entry.parseError}`);
      continue;
    }
    const v = entry.validation;
    if (!v || v.ok) continue;

    if (v.missingKeys.length > 0) {
      console.error(
        `❌ ${entry.file} missing ${v.missingKeys.length} key(s): ${v.missingKeys.join(", ")}`,
      );
    }
    if (v.extraKeys.length > 0) {
      console.error(
        `❌ ${entry.file} has ${v.extraKeys.length} extra key(s): ${v.extraKeys.join(", ")}`,
      );
    }
    if (v.emptyKeys.length > 0) {
      console.error(
        `❌ ${entry.file} has ${v.emptyKeys.length} empty value(s): ${v.emptyKeys.join(", ")}`,
      );
    }
    if (v.typeMismatches.length > 0) {
      console.error(
        `❌ ${entry.file} has type mismatch(es): ${v.typeMismatches.map((m) => `${m.key} (${m.expectedType} vs ${m.actualType})`).join(", ")}`,
      );
    }
    if (v.placeholderMismatches.length > 0) {
      console.error(
        `❌ ${entry.file} has placeholder mismatch(es): ${v.placeholderMismatches.map((m) => `${m.key} ({${m.expected.join(", ")}} vs {${m.actual.join(", ")}})`).join(", ")}`,
      );
    }
    if (v.untranslatedKeys.length > 0) {
      console.error(
        `❌ ${entry.file} has ${v.untranslatedKeys.length} untranslated key(s): ${v.untranslatedKeys.join(", ")}`,
      );
    }
    if (v.keyOrderMismatches.length > 0) {
      console.error(
        `❌ ${entry.file} has ${v.keyOrderMismatches.length} key ordering mismatch(es) vs ${report.referenceLocale}.json (first: ${v.keyOrderMismatches[0]})`,
      );
    }
  }

  if (report.missingSourceKeys.length > 0) {
    console.error("❌ Source files reference translation key(s) absent from messages/en.json:");
    for (const ref of report.missingSourceKeys) {
      console.error(`   - ${ref.file}: ${ref.key}`);
    }
  }
}

const isDirectRun =
  typeof process.argv[1] === "string" &&
  path.resolve(process.argv[1]).endsWith("check-i18n-keys.ts");

if (isDirectRun) {
  const jsonFlag = process.argv.includes("--json");
  const report = auditI18nCatalogs();

  if (jsonFlag) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    formatAuditReport(report);
  }

  if (!report.ok) {
    process.exit(1);
  }

  if (!jsonFlag) {
    const nonRefCount = Math.max(0, report.locales.length - 1);
    console.log(
      `✅ All ${nonRefCount} non-English translation catalog(s) are strictly aligned with messages/${report.referenceLocale}.json.`,
    );
  }
}
