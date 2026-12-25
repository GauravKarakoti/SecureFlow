import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { DEFAULT_LOCALE, SUPPORTED_LOCALES } from "../src/lib/i18n/config";
import { auditI18nCatalogs } from "./check-i18n-keys";

const tempDirs: string[] = [];

function createTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe("scripts/check-i18n-keys audit (#2458)", () => {
  it("passes cleanly on the repository messages/ catalogs and src/ references", () => {
    const report = auditI18nCatalogs();
    expect(report.ok).toBe(true);
    expect(report.missingLocaleFiles).toEqual([]);
    expect(report.unregisteredLocaleFiles).toEqual([]);
    expect(report.referenceErrors).toEqual([]);
    expect(report.missingSourceKeys).toEqual([]);
    const expectedLocales = [
      DEFAULT_LOCALE,
      ...SUPPORTED_LOCALES.filter((locale) => locale !== DEFAULT_LOCALE).sort(),
    ];
    expect(report.locales.map((l) => l.locale)).toEqual(expectedLocales);
    const referenceEntry = report.locales.find((l) => l.locale === report.referenceLocale);
    expect(referenceEntry?.metrics.keyCount).toBeGreaterThanOrEqual(159);
    for (const entry of report.locales) {
      expect(entry.metrics.keyCount).toBe(referenceEntry?.metrics.keyCount);
      if (entry.validation) {
        expect(entry.validation.ok).toBe(true);
      }
    }
  });

  it("fails on extra keys, missing locale files, unregistered catalogs, untranslated copy, and missing src keys", () => {
    const root = createTempDir("secureflow-i18n-");
    const messagesDir = path.join(root, "messages");
    const srcDir = path.join(root, "src");
    fs.mkdirSync(messagesDir, { recursive: true });
    fs.mkdirSync(srcDir, { recursive: true });

    fs.writeFileSync(
      path.join(messagesDir, "en.json"),
      JSON.stringify({ common: { save: "Save", cancel: "Cancel" } }, null, 2),
      "utf8",
    );
    fs.writeFileSync(
      path.join(messagesDir, "es.json"),
      JSON.stringify(
        { common: { save: "Guardar", cancel: "Cancel", staleExtra: "Extra" } },
        null,
        2,
      ),
      "utf8",
    );
    fs.writeFileSync(
      path.join(messagesDir, "fr.json"),
      JSON.stringify({ common: { save: "Enregistrer", cancel: "Annuler" } }, null, 2),
      "utf8",
    );
    fs.writeFileSync(
      path.join(srcDir, "Sample.tsx"),
      `import { useTranslations } from "@/components/i18n-provider";\nexport function Sample() { const t = useTranslations("common"); return <span>{t("missingBtn")}</span>; }\n`,
      "utf8",
    );

    const report = auditI18nCatalogs({
      messagesDir,
      srcDir,
      supportedLocales: ["en", "es", "hi"],
    });

    expect(report.ok).toBe(false);
    expect(report.missingLocaleFiles).toEqual(["hi.json"]);
    expect(report.unregisteredLocaleFiles).toEqual(["fr.json"]);
    expect(report.missingSourceKeys).toHaveLength(1);
    expect(report.missingSourceKeys[0]?.key).toBe("common.missingBtn");

    const esEntry = report.locales.find((l) => l.locale === "es");
    expect(esEntry?.validation?.ok).toBe(false);
    expect(esEntry?.validation?.extraKeys).toEqual(["common.staleExtra"]);
    expect(esEntry?.validation?.untranslatedKeys).toEqual(["common.cancel"]);
  });
});
