import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { parseSecureFlowConfig } from "@/lib/scanner/gate-config";
import {
  ANDROID_MANIFEST_RULE_IDS,
  isAndroidManifestFile,
  isDebugAndroidManifestVariant,
  runAndroidManifestRules,
} from "./android-manifest-rules";
import { buildSafeCorpusFileChanges } from "./safe-corpus";

function readManifestFixture(name: string): string {
  return fs.readFileSync(path.resolve(process.cwd(), "src/lib/rules/fixtures", name), "utf8");
}

describe("AndroidManifest.xml Security Rules (#3195)", () => {
  it("flags vulnerable debuggable, allowBackup without rules, cleartextTraffic, and exported component fixtures with element name, line number, CWE, and fix", () => {
    const cases = [
      {
        vulnFixture: "android-manifest-debuggable.vulnerable.xml",
        safeFixture: "android-manifest-debuggable.safe.xml",
        ruleId: ANDROID_MANIFEST_RULE_IDS.DEBUGGABLE_TRUE,
        cwe: "CWE-489",
        expectedSeverity: "HIGH",
        expectedElement: "<application",
        expectedLine: 5,
      },
      {
        vulnFixture: "android-manifest-allow-backup.vulnerable.xml",
        safeFixture: "android-manifest-allow-backup.safe.xml",
        ruleId: ANDROID_MANIFEST_RULE_IDS.ALLOW_BACKUP_NO_RULES,
        cwe: "CWE-926",
        expectedSeverity: "MEDIUM",
        expectedElement: "<application",
        expectedLine: 5,
      },
      {
        vulnFixture: "android-manifest-cleartext.vulnerable.xml",
        safeFixture: "android-manifest-cleartext.safe.xml",
        ruleId: ANDROID_MANIFEST_RULE_IDS.CLEARTEXT_TRAFFIC_TRUE,
        cwe: "CWE-319",
        expectedSeverity: "HIGH",
        expectedElement: "<application",
        expectedLine: 6,
      },
      {
        vulnFixture: "android-manifest-exported.vulnerable.xml",
        safeFixture: "android-manifest-exported.safe.xml",
        ruleId: ANDROID_MANIFEST_RULE_IDS.EXPORTED_NO_JUSTIFICATION,
        cwe: "CWE-926",
        expectedSeverity: "HIGH",
        expectedElement: "<service",
        expectedLine: 6,
      },
    ];

    for (const c of cases) {
      const vulnFindings = runAndroidManifestRules([
        {
          filename: "app/src/main/AndroidManifest.xml",
          patch: "",
          content: readManifestFixture(c.vulnFixture),
        },
      ]);

      expect(vulnFindings, c.vulnFixture).toHaveLength(1);
      const finding = vulnFindings[0]!;
      expect(finding.matchedSignatures).toContain(c.ruleId);
      expect(finding.cwe).toBe(c.cwe);
      expect(finding.severity).toBe(c.expectedSeverity);
      expect(finding.lineStart).toBe(c.expectedLine);
      expect(finding.codeSnippet).toContain(c.expectedElement);
      expect(finding.remediation?.trim().length).toBeGreaterThan(20);

      const safeFindings = runAndroidManifestRules([
        {
          filename: "app/src/main/AndroidManifest.xml",
          patch: "",
          content: readManifestFixture(c.safeFixture),
        },
      ]);
      expect(safeFindings, c.safeFixture).toEqual([]);
    }
  });

  it("flags exported activities and receivers lacking permission or intent-filter justification", () => {
    const manifest = [
      '<?xml version="1.0" encoding="utf-8"?>',
      '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.acme.app">',
      '  <application android:allowBackup="false">',
      '    <activity android:name=".UnprotectedSettingsActivity" android:exported="true" />',
      '    <receiver android:name=".UnprotectedCommandReceiver" android:exported="true">',
      "      <intent-filter />",
      "    </receiver>",
      "  </application>",
      "</manifest>",
    ].join("\n");

    const findings = runAndroidManifestRules([
      { filename: "app/src/release/AndroidManifest.xml", patch: "", content: manifest },
    ]);

    expect(findings).toHaveLength(2);
    expect(findings[0]!.codeSnippet).toContain("<activity");
    expect(findings[0]!.lineStart).toBe(4);
    expect(findings[1]!.codeSnippet).toContain("<receiver");
    expect(findings[1]!.lineStart).toBe(5);
  });

  it("downgrades findings to LOW severity on debug-only build variants", () => {
    const debuggableManifest = readManifestFixture("android-manifest-debuggable.vulnerable.xml");
    const cleartextManifest = readManifestFixture("android-manifest-cleartext.vulnerable.xml");

    expect(isDebugAndroidManifestVariant("app/src/debug/AndroidManifest.xml")).toBe(true);
    expect(isDebugAndroidManifestVariant("app/src/androidTest/AndroidManifest.xml")).toBe(true);
    expect(isDebugAndroidManifestVariant("app/src/release/AndroidManifest.xml")).toBe(false);
    expect(isAndroidManifestFile("app/src/main/AndroidManifest.xml")).toBe(true);

    const debugFindings = runAndroidManifestRules([
      { filename: "app/src/debug/AndroidManifest.xml", patch: "", content: debuggableManifest },
      {
        filename: "app/src/androidTest/AndroidManifest.xml",
        patch: "",
        content: cleartextManifest,
      },
    ]);

    expect(debugFindings).toHaveLength(2);
    expect(debugFindings.every((f) => f.severity === "LOW")).toBe(true);
  });

  it("evaluates added lines in unified diffs, respects disable config, ignores non-manifest/malformed XML, and has zero safe-corpus hits", () => {
    const fullManifest = readManifestFixture("android-manifest-cleartext.vulnerable.xml").trim();
    const lines = fullManifest.split("\n");
    const patch = [`@@ -0,0 +1,${lines.length} @@`, ...lines.map((l) => `+${l}`)].join("\n");

    const diffFindings = runAndroidManifestRules([
      { filename: "app/src/main/AndroidManifest.xml", patch },
    ]);
    expect(diffFindings).toHaveLength(1);
    expect(diffFindings[0]!.lineStart).toBe(6);

    expect(
      runAndroidManifestRules([{ filename: "app/src/main/AndroidManifest.xml", patch }], {
        enabled: false,
      }),
    ).toEqual([]);

    expect(
      runAndroidManifestRules([{ filename: "app/src/main/AndroidManifest.xml", patch }], {
        disabledRules: [ANDROID_MANIFEST_RULE_IDS.CLEARTEXT_TRAFFIC_TRUE],
      }),
    ).toEqual([]);

    const parsedCfg = parseSecureFlowConfig(JSON.stringify({ rules: { androidManifest: false } }));
    expect(parsedCfg.androidManifestRulesEnabled).toBe(false);

    expect(
      runAndroidManifestRules([
        { filename: "src/config.xml", patch: "", content: fullManifest },
        { filename: "app/src/main/AndroidManifest.xml", patch: "", content: "<broken" },
      ]),
    ).toEqual([]);

    expect(runAndroidManifestRules(buildSafeCorpusFileChanges())).toEqual([]);
  });
});
