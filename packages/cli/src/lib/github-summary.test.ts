import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it, expect, afterEach } from "vitest";
import {
  formatGithubStepSummary,
  writeGithubStepSummary,
  resolveGithubStepSummaryPath,
  escapeSummaryMarkdownCell,
  formatMaskedSnippetCell,
} from "./github-summary.js";
import type { FileScanResult } from "../scanner.js";
import type { AiFinding } from "./api-client.js";
import { REDACTION_PLACEHOLDER } from "../secret-masker.js";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "secureflow-gh-summary-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe("GitHub Step Summary Formatter & Writer (#2733)", () => {
  it("resolves $GITHUB_STEP_SUMMARY only when non-empty", () => {
    expect(resolveGithubStepSummaryPath({})).toBeNull();
    expect(resolveGithubStepSummaryPath({ GITHUB_STEP_SUMMARY: "" })).toBeNull();
    expect(resolveGithubStepSummaryPath({ GITHUB_STEP_SUMMARY: "   " })).toBeNull();
    expect(resolveGithubStepSummaryPath({ GITHUB_STEP_SUMMARY: " /tmp/step-summary.md " })).toBe(
      "/tmp/step-summary.md",
    );
  });

  it("formats a clean summary table when zero findings exist", () => {
    const md = formatGithubStepSummary([], []);

    expect(md).toContain("## 🛡️ SecureFlow Security Scan Summary");
    expect(md).toContain("✅ **Result:** Passed with no findings");
    expect(md).toContain("| CRITICAL | 0 |");
    expect(md).toContain("| HIGH | 0 |");
    expect(md).toContain("| MEDIUM | 0 |");
    expect(md).toContain("| LOW | 0 |");
    expect(md).toContain("| **Total** | **0** |");
    expect(md).toContain("No security findings or secret leaks were detected.");
    expect(md).not.toContain("### Top Findings");
  });

  it("aggregates local and AI findings by severity and sorts highest severity first", () => {
    const results: FileScanResult[] = [
      {
        path: "src/low.ts",
        violations: [
          {
            line: 4,
            text: "console.log(debugVar);",
            reason: "Low risk logging",
            severity: "LOW",
            ruleId: "low-rule",
            custom: true,
          },
        ],
      },
      {
        path: "src/high.ts",
        violations: [
          {
            line: 12,
            text: "console.log(process.env.SECRET_KEY);",
            reason: "Secret logged",
          },
        ],
      },
    ];
    const aiFindings: AiFinding[] = [
      {
        fileLocation: "src/critical.ts",
        lineStart: 9,
        severity: "CRITICAL",
        type: "Injection",
        description: "Unsanitized exec call",
        codeSnippet: "exec(userInput);",
      },
    ];

    const md = formatGithubStepSummary(results, aiFindings, { failed: true });

    expect(md).toContain("❌ **Result:** Blocked by policy threshold");
    expect(md).toContain("| CRITICAL | 1 |");
    expect(md).toContain("| HIGH | 1 |");
    expect(md).toContain("| MEDIUM | 0 |");
    expect(md).toContain("| LOW | 1 |");
    expect(md).toContain("| **Total** | **3** |");

    const critIdx = md.indexOf("| CRITICAL | Injection |");
    const highIdx = md.indexOf("| HIGH | secret-logging |");
    const lowIdx = md.indexOf("| LOW | low-rule |");
    expect(critIdx).toBeGreaterThan(-1);
    expect(highIdx).toBeGreaterThan(critIdx);
    expect(lowIdx).toBeGreaterThan(highIdx);
  });

  it("masks secrets, strips raw snippets, and escapes Markdown table/HTML/mention characters", () => {
    const ghSecret = ["ghp", "1234567890abcdefghijklmnopqrstuvwxyz"].join("_");
    const awsKey = ["AKIA", "IOSFODNN7EXAMPLE"].join("");

    const results: FileScanResult[] = [
      {
        path: "src/pipe|file<script>@team/ops.ts",
        violations: [
          {
            line: 7,
            text: `const gh = "${ghSecret}"; const aws = "${awsKey}"; | \`alert(1)\``,
            reason: "Secret leak",
            ruleId: "rule|with\\pipes`and*md",
            severity: "CRITICAL",
            custom: true,
          },
        ],
      },
    ];

    const md = formatGithubStepSummary(results, []);

    expect(md).not.toContain(ghSecret);
    expect(md).not.toContain(awsKey);
    expect(md).toContain(REDACTION_PLACEHOLDER);
    expect(md).not.toContain("<script>");
    expect(md).toContain("&lt;script&gt;");
    expect(md).toContain("&#64;team/ops.ts:7");
    expect(md).toContain("src/pipe\\|file");
    expect(md).toContain("rule\\|with\\\\pipes\\`and\\*md");

    expect(escapeSummaryMarkdownCell("a|b\nc<d>@user")).toBe("a\\|b<br>c&lt;d&gt;&#64;user");
    expect(formatMaskedSnippetCell(`Bearer ${ghSecret}`)).toContain("Bearer");
  });

  it("truncates large result sets with an omitted findings count", () => {
    const results: FileScanResult[] = [
      {
        path: "src/many.ts",
        violations: Array.from({ length: 20 }, (_, i) => ({
          line: i + 1,
          text: `console.log(process.env.SECRET_${i});`,
          reason: "Secret logged",
          severity: i < 5 ? "CRITICAL" : "HIGH",
          custom: true,
          ruleId: `rule-${i}`,
        })),
      },
    ];

    const md = formatGithubStepSummary(results, [], { maxFindings: 4 });

    expect(md).toContain("| **Total** | **20** |");
    expect(md).toContain("Showing top **4** of **20** findings (**16** omitted).");
    expect(md).toContain("rule-0");
    expect(md).toContain("rule-3");
    expect(md).not.toContain("rule-4");
  });

  it("writes only when GITHUB_STEP_SUMMARY exists and handles errors gracefully", () => {
    const dir = makeTempDir();
    const summaryPath = path.join(dir, "step-summary.md");
    fs.writeFileSync(summaryPath, "# Existing Step Summary\n", "utf-8");

    // Skipped when env var is absent
    expect(writeGithubStepSummary([], [], { env: {} })).toBe(false);
    expect(fs.readFileSync(summaryPath, "utf-8")).toBe("# Existing Step Summary\n");

    // Skipped on dry-run
    expect(
      writeGithubStepSummary([], [], {
        env: { GITHUB_STEP_SUMMARY: summaryPath },
        dryRun: true,
      }),
    ).toBe(false);

    // Written when env var is set
    const wrote = writeGithubStepSummary(
      [
        {
          path: "src/secret.ts",
          violations: [
            { line: 2, text: "console.log(process.env.API_KEY);", reason: "Secret leak" },
          ],
        },
      ],
      [],
      { env: { GITHUB_STEP_SUMMARY: summaryPath }, failed: true },
    );
    expect(wrote).toBe(true);
    const content = fs.readFileSync(summaryPath, "utf-8");
    expect(content).toContain("# Existing Step Summary\n");
    expect(content).toContain("## 🛡️ SecureFlow Security Scan Summary");
    expect(content).toContain("| HIGH | 1 |");

    // Unwritable directory path returns false instead of crashing CLI
    expect(writeGithubStepSummary([], [], { env: { GITHUB_STEP_SUMMARY: dir } })).toBe(false);
  });
});
