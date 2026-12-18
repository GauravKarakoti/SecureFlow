import { describe, expect, it } from "vitest";
import fs from "node:fs";
import path from "node:path";
import {
  parseSecureFlowConfig,
  resolveSsrfRuleOptions,
  resolveWeakCryptoRuleOptions,
} from "@/lib/scanner/gate-config";
import {
  RULE_FAMILY_SPECS,
  createRuleDisableFilter,
  formatRuleConfigWarningsNotice,
  formatRuleConfigWarningsSection,
} from "./disable-resolver";
import { CORS_COOKIE_RULE_IDS, runCorsCookieSecurityRules } from "./cors-cookie-rules";
import { DEFAULT_CREDENTIAL_RULE_IDS, runDefaultCredentialRules } from "./default-credential-rules";
import { DEPENDENCY_RULE_IDS, runDependencySecurityRules } from "./dependency-rules";
import { ERROR_STACK_DEBUG_RULE_IDS, runErrorStackDebugRules } from "./error-stack-debug-rules";
import { IAC_RULE_IDS, runIacSecurityRules } from "./iac-rules";
import { JWT_RULE_IDS, runJwtSecurityRules } from "./jwt-rules";
import { LICENSE_RULE_IDS, runLicenseSecurityRules } from "./license-rules";
import { OBFUSCATION_RULE_IDS, runObfuscationSecurityRules } from "./obfuscation-rules";
import { OPEN_REDIRECT_RULE_IDS, runOpenRedirectRules } from "./open-redirect-rules";
import { OUTBOUND_RULE_IDS, runOutboundSecurityRules } from "./outbound-rules";
import { PATH_TRAVERSAL_RULE_IDS, runPathTraversalRules } from "./path-traversal-rules";
import { PATTERN_RULE_IDS, runPatternSecurityRules } from "./pattern-rules";
import {
  PROTOTYPE_POLLUTION_RULE_IDS,
  scanChangedFileForPrototypePollution,
} from "./prototype-pollution-rules";
import { REDOS_RULE_IDS, runRedosSecurityRules } from "./redos-rules";
import { SENSITIVE_FILE_RULE_IDS, runSensitiveFileRules } from "./sensitive-file-rules";
import { SSRF_RULE_IDS, runSsrfSecurityRules } from "./ssrf-rules";
import { UNICODE_RULE_IDS, runUnicodeSecurityRules } from "./unicode-rules";
import { WEAK_CRYPTO_RULE_IDS, runWeakCryptoRules } from "./weak-crypto-rules";
import { RULE_IDS as WORKFLOW_RULE_IDS, runWorkflowSecurityRules } from "./workflow-rules";

describe("Shared rule disable resolver (#2915)", () => {
  it("is wired into every *-rules.ts module under src/lib/rules/ and covers every rule ID", () => {
    const rulesDir = path.resolve(process.cwd(), "src/lib/rules");
    const ruleFiles = fs
      .readdirSync(rulesDir)
      .filter((name) => name.endsWith("-rules.ts"))
      .sort();

    for (const file of ruleFiles) {
      const source = fs.readFileSync(path.join(rulesDir, file), "utf8");
      expect(
        source.includes("createRuleDisableFilter"),
        `Expected ${file} to use the shared createRuleDisableFilter helper`,
      ).toBe(true);
    }

    const allKnownIds = new Set(Object.values(RULE_FAMILY_SPECS).flatMap((spec) => spec.ruleIds));
    const exportedIds = [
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

    for (const id of exportedIds) {
      expect(allKnownIds.has(id), `Rule ID ${id} missing from RULE_FAMILY_SPECS`).toBe(true);
    }
  });

  it("supports canonical rules.disabledRules and all deprecated config shapes for backward compatibility", () => {
    const shapes = [
      // Canonical form
      JSON.stringify({ rules: { disabledRules: ["SEC_SSRF"] } }),
      // Deprecated form 1: rules.<key>: false (family name or rule ID)
      JSON.stringify({ rules: { ssrf: false } }),
      JSON.stringify({ rules: { SEC_SSRF: false } }),
      // Deprecated form 2: top-level <key>Enabled: false
      JSON.stringify({ ssrfRulesEnabled: false }),
      // Deprecated form 3: rules.<family>.enabled: false
      JSON.stringify({ rules: { ssrf: { enabled: false } } }),
      // Legacy aliases
      JSON.stringify({ disabledRules: ["ssrfRules"] }),
      JSON.stringify({ rules: { ssrf: { disabled: ["SEC_SSRF"] } } }),
    ];

    for (const rawConfig of shapes) {
      const parsed = parseSecureFlowConfig(rawConfig);
      expect(parsed.ruleConfigWarnings).toBeUndefined();
      expect(
        resolveSsrfRuleOptions(parsed).enabled,
        `Expected SSRF to be disabled for config: ${rawConfig}`,
      ).toBe(false);
    }

    const cryptoByAlias = parseSecureFlowConfig(
      JSON.stringify({ rules: { disabledRules: ["crypto"] } }),
    );
    expect(cryptoByAlias.ruleConfigWarnings).toBeUndefined();
    expect(resolveWeakCryptoRuleOptions(cryptoByAlias).enabled).toBe(false);
  });

  it("emits visible warnings with suggestions when a rule ID or key has a typo", () => {
    const typoIdConfig = parseSecureFlowConfig(
      JSON.stringify({
        rules: {
          disabledRules: ["SEC_SSRFF"],
        },
      }),
    );

    expect(typoIdConfig.ruleConfigWarnings).toHaveLength(1);
    expect(typoIdConfig.ruleConfigWarnings?.[0]).toMatchObject({
      kind: "unknown_rule_id",
      input: "SEC_SSRFF",
      location: "rules.disabledRules",
      suggestion: "SEC_SSRF",
    });

    const typoRuleKeyConfig = parseSecureFlowConfig(
      JSON.stringify({
        rules: {
          ssfr: false,
          unknownBlock: { enabled: false },
        },
      }),
    );
    expect(typoRuleKeyConfig.ruleConfigWarnings).toHaveLength(2);
    expect(typoRuleKeyConfig.ruleConfigWarnings?.[0]).toMatchObject({
      kind: "unknown_rule_key",
      input: "ssfr",
      location: "rules.ssfr",
      suggestion: "ssrf",
    });

    const typoTopLevelFlag = parseSecureFlowConfig(
      JSON.stringify({
        ssfrRulesEnabled: false,
      }),
    );
    expect(typoTopLevelFlag.ruleConfigWarnings).toHaveLength(1);
    expect(typoTopLevelFlag.ruleConfigWarnings?.[0]).toMatchObject({
      kind: "unknown_rule_key",
      input: "ssfrRulesEnabled",
      location: "ssfrRulesEnabled",
      suggestion: "ssrfRulesEnabled",
    });

    const notice = formatRuleConfigWarningsNotice(typoIdConfig.ruleConfigWarnings ?? []);
    const section = formatRuleConfigWarningsSection(typoIdConfig.ruleConfigWarnings ?? []);
    expect(notice).toContain("SEC_SSRFF");
    expect(notice).toContain("SEC_SSRF");
    expect(section).toContain("SEC_SSRFF");
    expect(section).toContain("rules.disabledRules");
  });

  it("applies createRuleDisableFilter consistently across all deterministic rule runners", () => {
    const ssrfFile = {
      filename: "src/api/proxy.ts",
      patch:
        '@@ -0,0 +1,3 @@\n+app.get("/proxy", async (req: any, res: any) => {\n+  const response = await axios.get(req.query.url as string);\n+});',
    };
    expect(runSsrfSecurityRules([ssrfFile]).length).toBeGreaterThan(0);
    expect(runSsrfSecurityRules([ssrfFile], { disabledRules: ["SEC_SSRF"] })).toEqual([]);

    const redirectFile = {
      filename: "src/api/redir.ts",
      patch:
        '@@ -0,0 +1,3 @@\n+app.get("/login", (req: any, res: any) => {\n+  res.redirect(req.query.next as string);\n+});',
    };
    expect(runOpenRedirectRules([redirectFile]).length).toBeGreaterThan(0);
    expect(runOpenRedirectRules([redirectFile], { disabledRules: ["open-redirect"] })).toEqual([]);

    const corsFile = {
      filename: "src/api/cors.ts",
      patch: '@@ -0,0 +1,1 @@\n+app.use(cors({ origin: "*", credentials: true }));',
    };
    expect(runCorsCookieSecurityRules([corsFile]).length).toBeGreaterThan(0);
    expect(runCorsCookieSecurityRules([corsFile], { disabledRules: ["cors"] })).toEqual([]);

    const cryptoFile = {
      filename: "src/api/hash.ts",
      patch:
        '@@ -0,0 +1,1 @@\n+const passwordHash = crypto.createHash("md5").update(pw).digest("hex");',
    };
    expect(runWeakCryptoRules([cryptoFile]).length).toBeGreaterThan(0);
    expect(runWeakCryptoRules([cryptoFile], { disabledRules: ["SEC_CRYPTO_WEAK_HASH"] })).toEqual(
      [],
    );

    const jwtFile = {
      filename: "src/api/jwt.ts",
      patch:
        '@@ -0,0 +1,1 @@\n+const tok = jwt.sign({ id: 1 }, "hardcoded-literal-secret", { expiresIn: "1h" });',
    };
    expect(runJwtSecurityRules([jwtFile]).length).toBeGreaterThan(0);
    expect(runJwtSecurityRules([jwtFile], { disabledRules: ["jwt"] })).toEqual([]);

    const redosFile = {
      filename: "src/api/re.ts",
      patch: "@@ -0,0 +1,1 @@\n+const bad = /^(a+)+$/;",
    };
    expect(runRedosSecurityRules([redosFile]).length).toBeGreaterThan(0);
    expect(runRedosSecurityRules([redosFile], { disabledRules: ["SEC_REDOS"] })).toEqual([]);

    const pathFile = {
      filename: "src/api/file.ts",
      patch: "@@ -0,0 +1,1 @@\n+const data = fs.readFileSync(req.query.path);",
    };
    expect(runPathTraversalRules([pathFile]).length).toBeGreaterThan(0);
    expect(runPathTraversalRules([pathFile], { disabledRules: ["SEC_PATH_TRAVERSAL"] })).toEqual(
      [],
    );

    const patternFile = {
      filename: "src/api/eval.ts",
      patch: "@@ -0,0 +1,1 @@\n+const out = eval(req.body.expr);",
    };
    expect(runPatternSecurityRules([patternFile]).length).toBeGreaterThan(0);
    expect(
      runPatternSecurityRules([patternFile], { disabledRules: ["SEC_JS_EVAL_USAGE"] }),
    ).toEqual([]);

    const protoFile = {
      filename: "src/api/merge.ts",
      patch: '@@ -0,0 +1,1 @@\n+target["__proto__"]["polluted"] = true;',
    };
    expect(scanChangedFileForPrototypePollution(protoFile).length).toBeGreaterThan(0);
    expect(
      scanChangedFileForPrototypePollution(protoFile, "repo", {
        disabledRules: ["SEC_JS_PROTOTYPE_POLLUTION_DIRECT"],
      }),
    ).toEqual([]);

    const iacFile = {
      filename: "Dockerfile",
      patch: "@@ -0,0 +1,2 @@\n+FROM node:22.14.0\n+USER root",
    };
    expect(runIacSecurityRules([iacFile]).length).toBeGreaterThan(0);
    expect(runIacSecurityRules([iacFile], { disabledRules: ["IAC_DOCKERFILE_USER_ROOT"] })).toEqual(
      [],
    );

    const credFile = {
      filename: "docker-compose.yml",
      patch:
        "@@ -0,0 +1,4 @@\n+services:\n+  db:\n+    environment:\n+      POSTGRES_USER: admin\n+      POSTGRES_PASSWORD: admin",
    };
    expect(runDefaultCredentialRules([credFile]).length).toBeGreaterThan(0);
    expect(
      runDefaultCredentialRules([credFile], { disabledRules: ["default-credentials"] }),
    ).toEqual([]);

    const errFile = {
      filename: "src/api/err.ts",
      patch:
        "@@ -0,0 +1,1 @@\n+app.use((err: any, _req: any, res: any) => res.status(500).send(err.stack));",
    };
    expect(runErrorStackDebugRules([errFile]).length).toBeGreaterThan(0);
    expect(runErrorStackDebugRules([errFile], { disabledRules: ["errorStack"] })).toEqual([]);

    const uniFile = {
      filename: "src/api/uni.ts",
      patch: "@@ -0,0 +1,1 @@\n+const ok = false; // \u202E comment",
    };
    expect(runUnicodeSecurityRules([uniFile]).length).toBeGreaterThan(0);
    expect(
      runUnicodeSecurityRules([uniFile], { disabledRules: ["SEC_UNICODE_BIDI_CONTROL"] }),
    ).toEqual([]);

    const obfFile = {
      filename: "src/api/obf.ts",
      patch: '@@ -0,0 +1,1 @@\n+eval(atob("YWxlcnQoMSk="));',
    };
    expect(runObfuscationSecurityRules([obfFile]).length).toBeGreaterThan(0);
    expect(runObfuscationSecurityRules([obfFile], { disabledRules: ["obfuscation"] })).toEqual([]);

    const outFile = {
      filename: "src/api/out.ts",
      patch: '@@ -0,0 +1,1 @@\n+const c2 = "198.51.100.1";',
    };
    expect(runOutboundSecurityRules([outFile]).length).toBeGreaterThan(0);
    expect(runOutboundSecurityRules([outFile], { disabledRules: ["outbound"] })).toEqual([]);

    const sensFile = {
      filename: ".env.production",
      patch: "@@ -0,0 +1,1 @@\n+PORT=3000",
    };
    expect(runSensitiveFileRules([sensFile]).length).toBeGreaterThan(0);
    expect(runSensitiveFileRules([sensFile], { disabledRules: ["sensitiveFile"] })).toEqual([]);

    const licFile = {
      filename: "package.json",
      patch: '@@ -0,0 +1,5 @@\n+{\n+  "dependencies": {\n+    "readline-sync": "^1.4.10"\n+  }\n+}',
    };
    expect(
      runLicenseSecurityRules([licFile], {
        denyList: ["GPL-3.0-only"],
        packageLicenseOverrides: { "readline-sync": "GPL-3.0-only" },
      }).length,
    ).toBeGreaterThan(0);
    expect(
      runLicenseSecurityRules([licFile], {
        denyList: ["GPL-3.0-only"],
        packageLicenseOverrides: { "readline-sync": "GPL-3.0-only" },
        disabledRules: ["licenses"],
      }),
    ).toEqual([]);

    const depFile = {
      filename: "package.json",
      patch: '@@ -0,0 +1,5 @@\n+{\n+  "dependencies": {\n+    "lodashs": "^4.17.21"\n+  }\n+}',
    };
    expect(runDependencySecurityRules([depFile]).length).toBeGreaterThan(0);
    expect(runDependencySecurityRules([depFile], { disabledRules: ["dependency"] })).toEqual([]);

    const wfFile = {
      filename: ".github/workflows/ci.yml",
      patch: "@@ -0,0 +1,3 @@\n+jobs:\n+  build:\n+    steps:\n+      - uses: actions/checkout@v4",
    };
    expect(runWorkflowSecurityRules([wfFile]).length).toBeGreaterThan(0);
    expect(runWorkflowSecurityRules([wfFile], { disabledRules: ["workflow"] })).toEqual([]);

    const filter = createRuleDisableFilter({ disabledRules: ["SEC_SSRF"] }, "ssrf");
    expect(filter.familyDisabled).toBe(true);
    expect(filter.isRuleDisabled("SEC_SSRF")).toBe(true);
  });
});
