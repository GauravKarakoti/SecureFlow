import { describe, it, expect } from "vitest";
import fs from "node:fs";
import path from "node:path";
import {
  DEFAULT_IDENTICAL_KEY_ALLOWLIST,
  MESSAGES,
  computeCatalogMetrics,
  flattenMessageKeys,
  translate,
  validateLocaleCatalog,
} from "./messages";
import { SUPPORTED_LOCALES, getLocaleDirection, isRtlLocale, normalizeLocale } from "./config";

describe("i18n message catalogs and translation alignment (#2367, #2458, #2844)", () => {
  it("keeps en.json, hi.json, es.json, and ar.json in strict key, type, order, translation, and placeholder parity", () => {
    const messagesDir = path.resolve(process.cwd(), "messages");
    const enRaw = fs.readFileSync(path.join(messagesDir, "en.json"), "utf8");
    const enCatalog = JSON.parse(enRaw) as Record<string, unknown>;

    const enKeys = flattenMessageKeys(enCatalog);
    expect(enKeys.length).toBeGreaterThan(20);

    for (const locale of SUPPORTED_LOCALES) {
      const targetPath = path.join(messagesDir, `${locale}.json`);
      expect(fs.existsSync(targetPath)).toBe(true);
      const targetRaw = fs.readFileSync(targetPath, "utf8");
      const targetCatalog = JSON.parse(targetRaw) as Record<string, unknown>;

      const result = validateLocaleCatalog(enCatalog, targetCatalog, {
        locale,
        identicalAllowlist: DEFAULT_IDENTICAL_KEY_ALLOWLIST,
      });

      expect(result.missingKeys).toEqual([]);
      expect(result.extraKeys).toEqual([]);
      expect(result.emptyKeys).toEqual([]);
      expect(result.referenceEmptyKeys).toEqual([]);
      expect(result.typeMismatches).toEqual([]);
      expect(result.placeholderMismatches).toEqual([]);
      expect(result.untranslatedKeys).toEqual([]);
      expect(result.keyOrderMismatches).toEqual([]);
      expect(result.ok).toBe(true);
    }
  });

  it("explains UTF-8 byte differences vs character counts across locales", () => {
    const messagesDir = path.resolve(process.cwd(), "messages");
    const readMetrics = (locale: string) => {
      const raw = fs.readFileSync(path.join(messagesDir, `${locale}.json`), "utf8");
      return computeCatalogMetrics(
        JSON.parse(raw) as Record<string, unknown>,
        Buffer.byteLength(raw, "utf8"),
      );
    };

    const enMetrics = readMetrics("en");
    const esMetrics = readMetrics("es");
    const hiMetrics = readMetrics("hi");

    expect(enMetrics.keyCount).toBe(hiMetrics.keyCount);
    expect(enMetrics.keyCount).toBe(esMetrics.keyCount);
    expect(hiMetrics.avgBytesPerChar).toBeGreaterThan(2);
    expect(enMetrics.avgBytesPerChar).toBeLessThan(1.2);
    expect(hiMetrics.fileUtf8Bytes).toBeGreaterThan(enMetrics.fileUtf8Bytes);
  });

  it("detects missing, extra, empty, type-mismatched, untranslated, placeholder, and key-order drift", () => {
    const reference = {
      meta: { languages: { en: "English" } },
      nav: {
        missionControl: "Mission Control",
        api: "API",
      },
      setup: {
        greeting: "Welcome, Agent {codename}",
      },
    };

    const driftingCandidate = {
      nav: {
        api: "API",
        missionControl: "Mission Control",
        extraLegacyKey: "Extra",
      },
      meta: {
        languages: {
          en: "   ",
        },
      },
      setup: {
        greeting: 42,
      },
    };

    const result = validateLocaleCatalog(reference, driftingCandidate, { locale: "es" });
    expect(result.ok).toBe(false);
    expect(result.extraKeys).toEqual(["nav.extraLegacyKey"]);
    expect(result.emptyKeys).toEqual(["meta.languages.en"]);
    expect(result.untranslatedKeys).toEqual(["nav.missionControl"]);
    expect(result.allowlistedIdenticalKeys).toEqual(["nav.api"]);
    expect(result.typeMismatches).toEqual([
      { key: "setup.greeting", expectedType: "string", actualType: "number" },
    ]);
    expect(result.keyOrderMismatches.length).toBeGreaterThan(0);

    const incomplete = { nav: { missionControl: "Control de Misión" } };
    const missingResult = validateLocaleCatalog(MESSAGES.en, incomplete);
    expect(missingResult.missingKeys).toContain("login.title");
  });

  it("falls back to English when a key is missing in the active locale", () => {
    const partialDict = MESSAGES.hi;
    const originalTitle = (partialDict.nav as Record<string, string>).missionControl;
    try {
      delete (partialDict.nav as Record<string, string>).missionControl;
      expect(translate("hi", "nav.missionControl")).toBe("Mission Control");
    } finally {
      (partialDict.nav as Record<string, string>).missionControl = originalTitle;
    }

    expect(translate("es", "nonexistent.translation.key")).toBe("nonexistent.translation.key");
  });

  it("translates strings and interpolates variables across en, hi, es, and ar", () => {
    expect(translate("en", "setup.grantedDescription", { codename: "Tokyo" })).toContain("Tokyo");
    expect(translate("hi", "setup.grantedDescription", { codename: "Tokyo" })).toContain("Tokyo");
    expect(translate("es", "setup.grantedDescription", { codename: "Tokyo" })).toContain("Tokyo");
    expect(translate("ar", "setup.grantedDescription", { codename: "Tokyo" })).toContain("Tokyo");
    expect(translate("es", "nav.missionControl")).toBe("Control de Misión");
    expect(translate("hi", "nav.missionControl")).toBe("मिशन कंट्रोल");
    expect(translate("ar", "nav.missionControl")).toBe("مركز العمليات");
  });

  it("normalizes browser/region locales safely and resolves RTL vs LTR text direction (#2844)", () => {
    expect(normalizeLocale("es-MX")).toBe("es");
    expect(normalizeLocale("hi-IN")).toBe("hi");
    expect(normalizeLocale("ar-SA")).toBe("ar");
    expect(normalizeLocale("fr-FR")).toBe("en");
    expect(normalizeLocale(null)).toBe("en");

    expect(isRtlLocale("ar")).toBe(true);
    expect(isRtlLocale("ar-EG")).toBe(true);
    expect(isRtlLocale("en")).toBe(false);
    expect(isRtlLocale("hi")).toBe(false);
    expect(isRtlLocale("es")).toBe(false);

    expect(getLocaleDirection("ar")).toBe("rtl");
    expect(getLocaleDirection("en")).toBe("ltr");
    expect(getLocaleDirection("hi")).toBe("ltr");
    expect(getLocaleDirection("es")).toBe("ltr");
  });
});
