import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { REDACTION_PLACEHOLDER, maskFindingText } from "@/lib/armor/secret-masking";
import { parseSecureFlowConfig, resolveMonitoringKeyRuleOptions } from "@/lib/scanner/gate-config";
import { buildSafeCorpusFileChanges } from "./safe-corpus";
import { MONITORING_KEY_RULE_IDS, runMonitoringAdminKeyRules } from "./monitoring-key-rules";

function readFixture(name: string): string {
  return fs.readFileSync(path.resolve(process.cwd(), "src/lib/rules/fixtures", name), "utf8");
}

function toAddedPatch(content: string): string {
  const lines = content.replace(/\r\n/g, "\n").split("\n");
  return [`@@ -0,0 +1,${lines.length} @@`, ...lines.map((line) => `+${line}`)].join("\n");
}

describe("Monitoring, Search & Analytics Admin Key Rules (#2994)", () => {
  it("flags all 8 secret/admin-scoped provider keys, explains their scope, and masks values", () => {
    const nrKey = ["NRAK", "ABCDEFGHIJKLMNOPQRSTUVWXYZ1"].join("-");
    const sentryTok = [
      "sntrys",
      "eyJpYXQiOjE3MDAwMDAwMDAsInVybCI6Imh0dHBzOi8vc2VudHJ5LmlvIn0=",
    ].join("_");
    const honeycombKey = ["hcaik", "0123456789abcdef0123456789abcdef"].join("_");
    const mapboxSecret = [
      "sk",
      "eyJ1IjoiZGVtb3VzZXIiLCJhIjoiY2wxMjM0NTY3In0",
      "Secr3tS1gn4tur3Value",
    ].join(".");
    const algoliaAdmin = "f1e2d3c4b5a69788796a5b4c3d2e1f00";
    const mixpanelSecret = "mp_svc_secret_9876543210abcdef";
    const ldSdk = ["sdk", "98765432", "1234", "4567", "89ab", "0123456789ab"].join("-");
    const posthogPersonal = ["phx", "PersonalApiKeyValue1234567890abcd"].join("_");

    const cases = [
      {
        ruleId: MONITORING_KEY_RULE_IDS.NEW_RELIC_USER_KEY,
        secret: nrKey,
        line: `export const NEW_RELIC_KEY = "${nrKey}";`,
        scopeKeyword: "NerdGraph",
      },
      {
        ruleId: MONITORING_KEY_RULE_IDS.SENTRY_AUTH_TOKEN,
        secret: sentryTok,
        line: `export const SENTRY_TOKEN = "${sentryTok}";`,
        scopeKeyword: "source maps",
      },
      {
        ruleId: MONITORING_KEY_RULE_IDS.HONEYCOMB_API_KEY,
        secret: honeycombKey,
        line: `export const HC_KEY = "${honeycombKey}";`,
        scopeKeyword: "telemetry",
      },
      {
        ruleId: MONITORING_KEY_RULE_IDS.MAPBOX_SECRET_TOKEN,
        secret: mapboxSecret,
        line: `export const MAPBOX_TOKEN = "${mapboxSecret}";`,
        scopeKeyword: "billing",
      },
      {
        ruleId: MONITORING_KEY_RULE_IDS.ALGOLIA_ADMIN_KEY,
        secret: algoliaAdmin,
        line: `export const ALGOLIA_ADMIN_KEY = "${algoliaAdmin}";`,
        scopeKeyword: "delete search indices",
      },
      {
        ruleId: MONITORING_KEY_RULE_IDS.MIXPANEL_SERVICE_SECRET,
        secret: mixpanelSecret,
        line: `export const MIXPANEL_SERVICE_ACCOUNT_SECRET = "${mixpanelSecret}";`,
        scopeKeyword: "export raw analytics",
      },
      {
        ruleId: MONITORING_KEY_RULE_IDS.LAUNCHDARKLY_SDK_KEY,
        secret: ldSdk,
        line: `export const LD_KEY = "${ldSdk}";`,
        scopeKeyword: "targeting rules",
      },
      {
        ruleId: MONITORING_KEY_RULE_IDS.POSTHOG_PERSONAL_KEY,
        secret: posthogPersonal,
        line: `export const PH_KEY = "${posthogPersonal}";`,
        scopeKeyword: "captured events",
      },
    ];

    for (const c of cases) {
      const findings = runMonitoringAdminKeyRules([
        { filename: "src/config/observability.ts", patch: `+${c.line}` },
      ]);
      expect(findings, c.ruleId).toHaveLength(1);
      expect(findings[0]!.matchedSignatures).toContain(c.ruleId);
      expect(findings[0]!.severity).toBe("CRITICAL");
      expect(findings[0]!.description.toLowerCase()).toContain(c.scopeKeyword.toLowerCase());
      expect(JSON.stringify(findings[0])).not.toContain(c.secret);

      // Verify secret-masking.ts redaction also covers the exact format
      const redacted = maskFindingText(c.line);
      expect(redacted, c.ruleId).toContain(REDACTION_PLACEHOLDER);
      expect(redacted, c.ruleId).not.toContain(c.secret);
    }
  });

  it("never flags public browser/client keys across all 8 providers", () => {
    const safeFixture = readFixture("monitoring-keys.safe.ts");
    const findings = runMonitoringAdminKeyRules([
      { filename: "src/config/client-analytics.ts", patch: toAddedPatch(safeFixture) },
    ]);
    expect(findings).toEqual([]);
  });

  it("flags vulnerable disk fixture file accurately", () => {
    const vulnFixture = readFixture("monitoring-keys.vulnerable.ts");
    const findings = runMonitoringAdminKeyRules([
      { filename: "src/config/server-monitoring.ts", patch: toAddedPatch(vulnFixture) },
    ]);
    expect(findings).toHaveLength(5);
  });

  it("respects disable configuration and produces zero false positives across safe corpus", () => {
    const cfg = parseSecureFlowConfig(
      JSON.stringify({
        rules: {
          disabledRules: [MONITORING_KEY_RULE_IDS.NEW_RELIC_USER_KEY],
        },
      }),
    );
    expect(resolveMonitoringKeyRuleOptions(cfg)).toEqual({
      enabled: true,
      disabledRules: [MONITORING_KEY_RULE_IDS.NEW_RELIC_USER_KEY],
    });

    const vulnFixture = readFixture("monitoring-keys.vulnerable.ts");
    expect(
      runMonitoringAdminKeyRules([{ filename: "config.ts", patch: toAddedPatch(vulnFixture) }], {
        enabled: false,
      }),
    ).toEqual([]);

    expect(
      runMonitoringAdminKeyRules([{ filename: "config.ts", patch: toAddedPatch(vulnFixture) }], {
        disabledRules: [MONITORING_KEY_RULE_IDS.ALGOLIA_ADMIN_KEY],
      }).some((f) => f.matchedSignatures?.includes(MONITORING_KEY_RULE_IDS.ALGOLIA_ADMIN_KEY)),
    ).toBe(false);

    expect(runMonitoringAdminKeyRules(buildSafeCorpusFileChanges())).toEqual([]);
  });
});
