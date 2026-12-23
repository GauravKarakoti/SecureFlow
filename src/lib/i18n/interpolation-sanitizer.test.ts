import { describe, expect, it } from "vitest";
import {
  auditAllLocalesAgainstBase,
  escapeHtmlInterpolationValue,
} from "./interpolation-sanitizer";
import {
  auditAllLocaleCatalogs,
  formatSafeIcuMessage,
  translate,
} from "./messages";

describe("interpolation-sanitizer", () => {
  it("escapes HTML/script characters in interpolated parameters and preserves fallback locale", () => {
    const xss = '<script>alert("xss")</script>';
    expect(escapeHtmlInterpolationValue(xss)).toBe(
      "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;",
    );

    const rendered = formatSafeIcuMessage("Repo {repo} has {count} alert(s)", {
      repo: '<img src=x onerror="alert(1)">',
      count: 3,
    });
    expect(rendered).toBe(
      "Repo &lt;img src=x onerror=&quot;alert(1)&quot;&gt; has 3 alert(s)",
    );

    // Unknown locale falls back to canonical 'en' without throwing
    expect(translate("xx-unknown", "nav.dashboard")).toBeTruthy();
  });

  it("audits multi-locale catalogs for missing keys, extra keys, and placeholder mismatches", () => {
    const audit = auditAllLocalesAgainstBase(
      {
        en: { greeting: "Hello {name}", title: "SecureFlow" },
        es: { greeting: "Hola {user}", extraKey: "Extra" },
      },
      "en",
    );

    expect(audit.valid).toBe(false);
    expect(audit.locales).toHaveLength(1);
    expect(audit.locales[0].locale).toBe("es");
    expect(audit.locales[0].missingKeys).toEqual(["title"]);
    expect(audit.locales[0].extraKeys).toEqual(["extraKey"]);
    expect(audit.locales[0].placeholderMismatches).toEqual([
      { key: "greeting", expected: ["name"], actual: ["user"] },
    ]);

    const realCatalogAudit = auditAllLocaleCatalogs();
    expect(realCatalogAudit.baseLocale).toBe("en");
  });
});
