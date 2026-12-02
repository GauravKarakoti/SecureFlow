import { describe, it, expect } from "vitest";
import fs from "node:fs";
import path from "node:path";
import {
  FRAMEWORK_PRESETS,
  FRAMEWORK_PRESET_IDS,
  policyPresetSchema,
  normalizePresetIds,
  resolvePresetsByIds,
  extractPresetFromComplianceTags,
  suggestPresetsFromManifests,
  toScannerActivePolicies,
  runPresetSecurityRules,
  presetComplianceTag,
} from "./presets";
import { renderScanReportSummary } from "@/lib/github/scan-report";

describe("framework policy presets (#2166)", () => {
  it("validates every preset JSON data file against the Zod schema", () => {
    const dataDir = path.resolve(__dirname, "presets/data");
    const files = fs.readdirSync(dataDir).filter((f) => f.endsWith(".json"));
    expect(files.length).toBeGreaterThanOrEqual(4);

    for (const file of files) {
      const parsedJson = JSON.parse(fs.readFileSync(path.join(dataDir, file), "utf8"));
      const parsed = policyPresetSchema.parse(parsedJson);
      expect(parsed.id).toBe(path.basename(file, ".json"));
      expect(parsed.policies.length).toBeGreaterThanOrEqual(1);
    }
  });

  it("includes curated Next.js, Express, Django, and Spring presets", () => {
    expect(FRAMEWORK_PRESET_IDS).toEqual(["nextjs", "express", "django", "spring"]);
    for (const preset of FRAMEWORK_PRESETS) {
      expect(preset.name).toBeTruthy();
      expect(preset.description).toBeTruthy();
      expect(preset.framework).toBeTruthy();
      for (const policy of preset.policies) {
        expect(policy.guidance.length).toBeGreaterThan(10);
      }
    }
  });

  it("normalizes and resolves presets independently", () => {
    expect(normalizePresetIds(["DJANGO", "unknown-id", "nextjs", "django"])).toEqual([
      "django",
      "nextjs",
    ]);
    const resolved = resolvePresetsByIds(["express"]);
    expect(resolved.map((p) => p.id)).toEqual(["express"]);
    const activePolicies = toScannerActivePolicies(["express"]);
    expect(activePolicies.every((p) => p.presetId === "express")).toBe(true);
    expect(activePolicies[0]?.name).toContain("Express Security Preset");
  });

  it("extracts preset attribution from finding compliance tags", () => {
    const tag = presetComplianceTag("nextjs");
    const extracted = extractPresetFromComplianceTags([tag, "Next.js Security Preset"]);
    expect(extracted).toEqual({
      presetId: "nextjs",
      presetName: "Next.js Security Preset",
    });
    expect(extractPresetFromComplianceTags(["BASELINE"])).toBeNull();
  });

  it("suggests framework presets accurately from sample manifests", () => {
    const nextAndExpress = suggestPresetsFromManifests([
      {
        filename: "package.json",
        content: JSON.stringify({
          name: "sample-web-app",
          dependencies: { next: "15.1.0", express: "^4.21.0" },
        }),
      },
    ]);
    expect(nextAndExpress.map((s) => s.preset.id)).toEqual(["nextjs", "express"]);
    expect(nextAndExpress[0]?.detectedVia[0]).toContain("package.json");

    const django = suggestPresetsFromManifests([
      { filename: "requirements.txt", content: "Django==5.1.2\ndjangorestframework==3.15.2\n" },
      { filename: "manage.py", content: "#!/usr/bin/env python\n" },
    ]);
    expect(django.map((s) => s.preset.id)).toEqual(["django"]);

    const spring = suggestPresetsFromManifests([
      {
        filename: "pom.xml",
        content:
          "<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>",
      },
      {
        filename: "src/main/resources/application.yml",
        content: "management:\n  endpoints:\n    web:\n      exposure:\n        include: '*'\n",
      },
    ]);
    expect(spring.map((s) => s.preset.id)).toEqual(["spring"]);
  });

  it("runs enabled preset rules and attributes findings with the preset name", () => {
    const findings = runPresetSecurityRules(
      [
        {
          filename: "pages/profile.tsx",
          patch: [
            "@@ -1,0 +1,6 @@",
            "+export async function getServerSideProps(ctx) {",
            "+  const user = await prisma.user.findUnique({ where: { id: ctx.params.id } });",
            "+  const secret = process.env.ADMIN_API_SECRET;",
            "+  return { props: { user, secret } };",
            "+}",
          ].join("\n"),
        },
        {
          filename: "backend/settings.py",
          patch: ["@@ -1,0 +1,3 @@", "+DEBUG = True", "+ALLOWED_HOSTS = ['*']"].join("\n"),
        },
        {
          filename: "src/main/resources/application.properties",
          patch: "@@ -1,0 +1,1 @@\n+management.endpoints.web.exposure.include=*\n",
        },
      ],
      { activePresetIds: ["nextjs", "django", "spring"], repositoryId: "repo-1" },
    );

    expect(findings.length).toBeGreaterThanOrEqual(3);
    const nextFinding = findings.find((f) => f.presetId === "nextjs");
    expect(nextFinding?.presetName).toBe("Next.js Security Preset");
    expect(nextFinding?.complianceTags).toContain("preset:nextjs");

    const djangoFinding = findings.find((f) => f.presetId === "django");
    expect(djangoFinding?.presetName).toBe("Django Security Preset");

    const springFinding = findings.find((f) => f.presetId === "spring");
    expect(springFinding?.presetName).toBe("Spring Boot Security Preset");

    // Disabled presets must not run
    const expressOnly = runPresetSecurityRules(
      [
        {
          filename: "backend/settings.py",
          patch: "@@ -1,0 +1,1 @@\n+DEBUG = True\n",
        },
      ],
      { activePresetIds: ["express"], repositoryId: "repo-1" },
    );
    expect(expressOnly).toHaveLength(0);
  });

  it("shows active framework presets and per-finding preset names in PR summary comments", () => {
    const comment = renderScanReportSummary({
      findings: [
        {
          type: "Misconfig",
          severity: "HIGH",
          fileLocation: "backend/settings.py",
          explanation: "Django DEBUG mode enabled in production config.",
          remediation: "Set DEBUG = False.",
          presetName: "Django Security Preset",
          policyName: "Django DEBUG Enabled in Settings",
        },
      ],
      totalFindings: 1,
      inlineCount: 0,
      activePresets: [
        { id: "django", name: "Django Security Preset", framework: "Django" },
        { id: "nextjs", name: "Next.js Security Preset", framework: "Next.js" },
      ],
    });

    expect(comment).toContain("### 🧩 Active Framework Presets (2)");
    expect(comment).toContain("**Django Security Preset** (`django` — Django)");
    expect(comment).toContain("**Next.js Security Preset** (`nextjs` — Next.js)");
    expect(comment).toContain("**Preset:** Django Security Preset");
  });
});
