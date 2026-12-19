import { describe, expect, it } from "vitest";
import { parseSecureFlowConfig, resolveSubmoduleRuleOptions } from "@/lib/scanner/gate-config";
import { SUBMODULE_RULE_IDS, runSubmoduleSecurityRules } from "./submodule-rules";

const FAKE_URL_TOKEN = "tok_secret_value_123456";

describe("submodule-rules (#2846)", () => {
  it("flags newly added HTTPS submodules with a review-required finding containing the URL", () => {
    const patch = [
      "@@ -0,0 +1,3 @@",
      '+[submodule "vendor/sdk"]',
      "+  path = vendor/sdk",
      "+  url = https://github.com/external-org/sdk.git",
    ].join("\n");

    const findings = runSubmoduleSecurityRules([{ filename: ".gitmodules", patch }]);
    expect(findings).toHaveLength(1);
    expect(findings[0].matchedSignatures).toContain(SUBMODULE_RULE_IDS.ADDED_SUBMODULE);
    expect(findings[0].description).toContain("Review required");
    expect(findings[0].description).toContain("https://github.com/external-org/sdk.git");
    expect(findings[0]?.remediation?.length).toBeGreaterThan(20);
  });

  it("flags changed submodule URLs showing both old and new URLs", () => {
    const patch = [
      "@@ -1,3 +1,3 @@",
      ' [submodule "vendor/sdk"]',
      "   path = vendor/sdk",
      "-  url = https://github.com/trusted-org/sdk.git",
      "+  url = https://evil-mirror.example.org/sdk.git",
    ].join("\n");

    const findings = runSubmoduleSecurityRules([{ filename: ".gitmodules", patch }]);
    expect(findings).toHaveLength(1);
    expect(findings[0].matchedSignatures).toContain(SUBMODULE_RULE_IDS.CHANGED_SUBMODULE_URL);
    expect(findings[0].description).toContain("https://github.com/trusted-org/sdk.git");
    expect(findings[0].description).toContain("https://evil-mirror.example.org/sdk.git");
  });

  it("flags URLs containing embedded credentials as HIGH severity with masked secrets", () => {
    const urlWithCreds = `https://ci-bot:${FAKE_URL_TOKEN}@git.example.com/private/repo.git`;
    const patch = [
      "@@ -0,0 +1,3 @@",
      '+[submodule "deps/private"]',
      "+  path = deps/private",
      `+  url = ${urlWithCreds}`,
    ].join("\n");

    const findings = runSubmoduleSecurityRules([{ filename: ".gitmodules", patch }], {
      allowedHosts: ["git.example.com"],
    });

    expect(findings).toHaveLength(1);
    expect(findings[0].severity).toBe("HIGH");
    expect(findings[0].matchedSignatures).toContain(SUBMODULE_RULE_IDS.EMBEDDED_CREDENTIALS);
    expect(findings[0].description).not.toContain(FAKE_URL_TOKEN);
    expect(findings[0].codeSnippet).not.toContain(FAKE_URL_TOKEN);
    expect(findings[0].codeSnippet).toContain("[REDACTED]");
  });

  it("flags non-HTTPS URLs (http://, git://, and SSH SCP URLs)", () => {
    const patch = [
      "@@ -0,0 +1,6 @@",
      '+[submodule "vendor/insecure"]',
      "+  path = vendor/insecure",
      "+  url = http://mirror.example.com/lib.git",
      '+[submodule "vendor/gitproto"]',
      "+  path = vendor/gitproto",
      "+  url = git://git.example.com/lib.git",
    ].join("\n");

    const findings = runSubmoduleSecurityRules([{ filename: ".gitmodules", patch }]);
    expect(findings).toHaveLength(2);
    expect(findings.every((f) => f.severity === "HIGH")).toBe(true);
    expect(
      findings.every((f) => f.matchedSignatures?.includes(SUBMODULE_RULE_IDS.NON_HTTPS_URL)),
    ).toBe(true);
  });

  it("produces no findings for allowlisted HTTPS hosts and flags hosts outside allowlist", () => {
    const allowedPatch = [
      "@@ -0,0 +1,3 @@",
      '+[submodule "vendor/internal"]',
      "+  path = vendor/internal",
      "+  url = https://github.com/our-org/internal-sdk.git",
    ].join("\n");

    const gitlinkPatch = [
      "diff --git a/vendor/internal b/vendor/internal",
      "new file mode 160000",
      "index 0000000..a1b2c3d",
      "--- /dev/null",
      "+++ b/vendor/internal",
      "@@ -0,0 +1 @@",
      "+Subproject commit a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
    ].join("\n");

    const cfg = parseSecureFlowConfig(
      JSON.stringify({
        rules: {
          submodules: {
            enabled: true,
            allowedHosts: ["github.com", "*.internal.example"],
          },
        },
      }),
    );
    const resolved = resolveSubmoduleRuleOptions(cfg);

    const safeFindings = runSubmoduleSecurityRules(
      [
        { filename: ".gitmodules", patch: allowedPatch },
        { filename: "vendor/internal", patch: gitlinkPatch },
      ],
      { enabled: resolved.enabled, allowedHosts: resolved.allowedHosts },
    );
    expect(safeFindings).toEqual([]);

    const untrustedPatch = [
      "@@ -1,3 +1,3 @@",
      ' [submodule "vendor/internal"]',
      "   path = vendor/internal",
      "-  url = https://github.com/our-org/internal-sdk.git",
      "+  url = https://untrusted.evil.org/our-org/internal-sdk.git",
    ].join("\n");

    const untrustedFindings = runSubmoduleSecurityRules(
      [{ filename: ".gitmodules", patch: untrustedPatch }],
      { enabled: resolved.enabled, allowedHosts: resolved.allowedHosts },
    );
    expect(untrustedFindings).toHaveLength(1);
    expect(untrustedFindings[0].matchedSignatures).toContain(SUBMODULE_RULE_IDS.UNTRUSTED_HOST);
    expect(untrustedFindings[0].description).toContain(
      "https://github.com/our-org/internal-sdk.git",
    );
    expect(untrustedFindings[0].description).toContain(
      "https://untrusted.evil.org/our-org/internal-sdk.git",
    );
  });

  it("ignores removed submodules and removed gitlinks while flagging added/updated gitlinks", () => {
    const removedGitmodules = [
      "@@ -1,3 +0,0 @@",
      '-[submodule "vendor/deprecated"]',
      "-  path = vendor/deprecated",
      "-  url = https://github.com/old/deprecated.git",
    ].join("\n");

    const removedGitlink = [
      "deleted file mode 160000",
      "--- a/vendor/deprecated",
      "+++ /dev/null",
      "@@ -1 +0,0 @@",
      "-Subproject commit 1111111111111111111111111111111111111111",
    ].join("\n");

    expect(
      runSubmoduleSecurityRules([
        { filename: ".gitmodules", patch: removedGitmodules },
        { filename: "vendor/deprecated", patch: removedGitlink },
      ]),
    ).toEqual([]);

    const updatedGitlink = [
      "--- a/vendor/sdk",
      "+++ b/vendor/sdk",
      "@@ -1 +1 @@",
      "-Subproject commit 1111111111111111111111111111111111111111",
      "+Subproject commit 2222222222222222222222222222222222222222",
    ].join("\n");

    const changedFindings = runSubmoduleSecurityRules([
      { filename: "vendor/sdk", patch: updatedGitlink },
    ]);
    expect(changedFindings).toHaveLength(1);
    expect(changedFindings[0].matchedSignatures).toContain(SUBMODULE_RULE_IDS.GITLINK_MODIFIED);
    expect(changedFindings[0].description).toContain("1111111111111111111111111111111111111111");
    expect(changedFindings[0].description).toContain("2222222222222222222222222222222222222222");
  });
});
