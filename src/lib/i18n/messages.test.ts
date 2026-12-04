import { describe, it, expect } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { MESSAGES, flattenMessageKeys, translate, validateLocaleCatalog } from "./messages";
import { SUPPORTED_LOCALES, normalizeLocale } from "./config";

describe("i18n message catalogs and translation fallback (#2367)", () => {
  it("keeps en.json, hi.json, and es.json in strict key and placeholder parity", () => {
    const messagesDir = path.resolve(process.cwd(), "messages");
    const enCatalog = JSON.parse(
      fs.readFileSync(path.join(messagesDir, "en.json"), "utf8"),
    ) as Record<string, unknown>;

    const enKeys = flattenMessageKeys(enCatalog);
    expect(enKeys.length).toBeGreaterThan(20);

    for (const locale of SUPPORTED_LOCALES) {
      const targetPath = path.join(messagesDir, `${locale}.json`);
      expect(fs.existsSync(targetPath)).toBe(true);
      const targetCatalog = JSON.parse(fs.readFileSync(targetPath, "utf8")) as Record<
        string,
        unknown
      >;
      const result = validateLocaleCatalog(enCatalog, targetCatalog);
      expect(result.missingKeys).toEqual([]);
      expect(result.placeholderMismatches).toEqual([]);
    }
  });

  it("detects missing translation keys against en.json", () => {
    const reference = MESSAGES.en;
    const incompleteCandidate = {
      nav: {
        missionControl: "Control de Misión",
      },
    };

    const result = validateLocaleCatalog(reference, incompleteCandidate);
    expect(result.missingKeys.length).toBeGreaterThan(0);
    expect(result.missingKeys).toContain("login.title");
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

  it("translates strings and interpolates variables across en, hi, and es", () => {
    expect(translate("en", "setup.grantedDescription", { codename: "Tokyo" })).toContain("Tokyo");
    expect(translate("hi", "setup.grantedDescription", { codename: "Tokyo" })).toContain("Tokyo");
    expect(translate("es", "setup.grantedDescription", { codename: "Tokyo" })).toContain("Tokyo");
    expect(translate("es", "nav.missionControl")).toBe("Control de Misión");
    expect(translate("hi", "nav.missionControl")).toBe("मिशन कंट्रोल");
  });

  it("normalizes browser/region locales safely to supported locales", () => {
    expect(normalizeLocale("es-MX")).toBe("es");
    expect(normalizeLocale("hi-IN")).toBe("hi");
    expect(normalizeLocale("fr-FR")).toBe("en");
    expect(normalizeLocale(null)).toBe("en");
  });
});
