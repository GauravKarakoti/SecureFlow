import { describe, expect, it } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { CORS_COOKIE_RULE_IDS } from "../src/lib/rules/cors-cookie-rules";
import { DEFAULT_CREDENTIAL_RULE_IDS } from "../src/lib/rules/default-credential-rules";
import { DEPENDENCY_RULE_IDS } from "../src/lib/rules/dependency-rules";
import { ERROR_STACK_DEBUG_RULE_IDS } from "../src/lib/rules/error-stack-debug-rules";
import { IAC_RULE_IDS } from "../src/lib/rules/iac-rules";
import { JWT_RULE_IDS } from "../src/lib/rules/jwt-rules";
import { LICENSE_RULE_IDS } from "../src/lib/rules/license-rules";
import { OBFUSCATION_RULE_IDS } from "../src/lib/rules/obfuscation-rules";
import { OPEN_REDIRECT_RULE_IDS } from "../src/lib/rules/open-redirect-rules";
import { OUTBOUND_RULE_IDS } from "../src/lib/rules/outbound-rules";
import { PATH_TRAVERSAL_RULE_IDS } from "../src/lib/rules/path-traversal-rules";
import { PATTERN_RULE_IDS } from "../src/lib/rules/pattern-rules";
import { PROTOTYPE_POLLUTION_RULE_IDS } from "../src/lib/rules/prototype-pollution-rules";
import { REDOS_RULE_IDS } from "../src/lib/rules/redos-rules";
import { SENSITIVE_FILE_RULE_IDS } from "../src/lib/rules/sensitive-file-rules";
import { SSRF_RULE_IDS } from "../src/lib/rules/ssrf-rules";
import { UNICODE_RULE_IDS } from "../src/lib/rules/unicode-rules";
import { WEAK_CRYPTO_RULE_IDS } from "../src/lib/rules/weak-crypto-rules";
import { RULE_IDS as WORKFLOW_RULE_IDS } from "../src/lib/rules/workflow-rules";
import { DETERMINISTIC_RULE_CATALOG } from "../src/lib/rules/catalog";
import { renderRulesMarkdown, syncRulesDocs } from "./generate-rules-docs";

describe("Deterministic rules documentation generator (#2916)", () => {
  it("documents every exported deterministic rule ID with CWE, severity, languages, disable key, and vulnerable/safe examples", () => {
    const expectedIds = [
      ...Object.values(CORS_COOKIE_RULE_IDS),
      ...Object.values(DEFAULT_CREDENTIAL_RULE_IDS),
      ...Object.values(DEPENDENCY_RULE_IDS),
      ...Object.values(ERROR_STACK_DEBUG_RULE_IDS),
      ...Object.values(IAC_RULE_IDS),
      ...Object.values(JWT_RULE_IDS),
      ...Object.values(LICENSE_RULE_IDS),
      ...Object.values(OBFUSCATION_RULE_IDS),
      ...Object.values(OPEN_REDIRECT_RULE_IDS),
      ...Object.values(OUTBOUND_RULE_IDS),
      ...Object.values(PATH_TRAVERSAL_RULE_IDS),
      ...Object.values(PATTERN_RULE_IDS),
      ...Object.values(PROTOTYPE_POLLUTION_RULE_IDS),
      ...Object.values(REDOS_RULE_IDS),
      ...Object.values(SENSITIVE_FILE_RULE_IDS),
      ...Object.values(SSRF_RULE_IDS),
      ...Object.values(UNICODE_RULE_IDS),
      ...Object.values(WEAK_CRYPTO_RULE_IDS),
      ...Object.values(WORKFLOW_RULE_IDS),
    ];

    const catalogIds = DETERMINISTIC_RULE_CATALOG.map((r) => r.id);
    expect(new Set(catalogIds).size).toBe(catalogIds.length);

    for (const id of expectedIds) {
      expect(catalogIds, `Rule ID ${id} missing from DETERMINISTIC_RULE_CATALOG`).toContain(id);
    }

    for (const entry of DETERMINISTIC_RULE_CATALOG) {
      expect(entry.cwe).toMatch(/^CWE-\d+$/);
      expect(["CRITICAL", "HIGH", "MEDIUM", "LOW"]).toContain(entry.severity);
      expect(entry.languages.length).toBeGreaterThan(0);
      expect(entry.disableKey).toContain("disabledRules");

      const vulnPath = path.resolve(process.cwd(), entry.vulnerableExample.fixturePath);
      const safePath = path.resolve(process.cwd(), entry.safeExample.fixturePath);
      expect(fs.existsSync(vulnPath), `Missing vulnerable fixture ${vulnPath}`).toBe(true);
      expect(fs.existsSync(safePath), `Missing safe fixture ${safePath}`).toBe(true);
    }
  });

  it("matches committed docs/rules.md cleanly and detects out-of-date content", async () => {
    const checkResult = await syncRulesDocs({ checkOnly: true });
    expect(checkResult.inSync).toBe(true);

    const rendered = await renderRulesMarkdown();
    expect(rendered).toContain("<!-- GENERATED FILE — DO NOT EDIT MANUALLY.");
    expect(rendered).toContain("**Vulnerable example**");
    expect(rendered).toContain("**Safe example**");

    // Simulate an out-of-date committed docs/rules.md in a temp copy.
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "rules-docs-drift-"));
    try {
      const targetPath = path.join(tmpDir, "docs", "rules.md");
      fs.mkdirSync(path.dirname(targetPath), { recursive: true });
      fs.writeFileSync(targetPath, "# Stale rules docs\n", "utf8");

      const staleCheck = await syncRulesDocs({
        repoRoot: process.cwd(),
        outputRelPath: path.relative(process.cwd(), targetPath),
        checkOnly: true,
      });
      expect(staleCheck.inSync).toBe(false);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("links docs/rules.md from README, VitePress docs, dashboard help, and CI", () => {
    const readme = fs.readFileSync(path.resolve(process.cwd(), "README.md"), "utf8");
    expect(readme).toContain("./docs/rules.md");

    const ci = fs.readFileSync(path.resolve(process.cwd(), ".github/workflows/ci.yml"), "utf8");
    expect(ci).toContain("npm run verify:rules-docs");

    const policiesPage = fs.readFileSync(
      path.resolve(process.cwd(), "src/app/dashboard/policies/page.tsx"),
      "utf8",
    );
    expect(policiesPage).toContain("https://secureflow-docs.netlify.app/rules");
  });
});
