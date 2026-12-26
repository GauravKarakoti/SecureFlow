import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { RETENTION_RULES } from "@/lib/retention/policy";
import { SUPPORTED_AI_PROVIDERS } from "@/ai/model-config";

describe("Data Handling documentation accuracy & navigation links (#3199)", () => {
  const rootDir = path.resolve(__dirname, "../../..");
  const dataHandlingPath = path.join(rootDir, "docs/data-handling.md");
  const readmePath = path.join(rootDir, "README.md");
  const dashboardFooterPath = path.join(rootDir, "src/components/dashboard-footer.tsx");

  it("includes a Mermaid data-flow diagram and all required categories with storage, retention, redaction, and recipients", () => {
    const content = fs.readFileSync(dataHandlingPath, "utf8");

    expect(content).toContain("```mermaid");
    expect(content).toContain("flowchart LR");

    // Table headers covering storage, retention, redaction, and third-party recipients
    expect(content).toContain("Storage Location");
    expect(content).toContain("Retention");
    expect(content).toContain("Redaction Applied");
    expect(content).toContain("Third-Party Recipients");

    // Required data categories
    expect(content).toContain("**Diff Content**");
    expect(content).toContain("**Findings**");
    expect(content).toContain("**Snippets (`Finding.codeSnippet`)**");
    expect(content).toContain("**Tokens & Credentials**");
    expect(content).toContain("**Audit Logs**");

    // Cross-links to threat model, retention docs/settings, and AI provider options
    expect(content).toContain("./threat-model.md");
    expect(content).toContain("./data-retention.md");
    expect(content).toContain("./local-inference.md");
    expect(content).toContain("./environment-variables.md");

    // Retention defaults match src/lib/retention/policy.ts
    for (const rule of RETENTION_RULES) {
      expect(content).toContain(rule.envVar);
      expect(content).toContain(`${rule.defaultDays}`);
    }

    // Documented AI providers match SUPPORTED_AI_PROVIDERS
    for (const provider of SUPPORTED_AI_PROVIDERS) {
      expect(content).toContain(`\`${provider}\``);
    }
  });

  it("is linked from both README.md and DashboardFooter", () => {
    const readme = fs.readFileSync(readmePath, "utf8");
    const dashboardFooter = fs.readFileSync(dashboardFooterPath, "utf8");

    expect(readme).toContain("./docs/data-handling.md");
    expect(dashboardFooter).toContain("data-handling");
  });
});
