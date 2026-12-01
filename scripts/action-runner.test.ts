import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import {
  normalizeSeverity,
  calculateHighestSeverity,
  shouldFailBuild,
  parseSarifSummary,
  formatActionCommentBody,
  writeGithubOutputs,
  postOrUpdatePRComment,
  generateActionBadgeSvg,
  writeBadgeFile,
  run,
  SECUREFLOW_ACTION_MARKER,
  BADGE_COLORS,
} from "./action-runner.js";

describe("SecureFlow GitHub Action Runner (action.yml)", () => {
  describe("Severity normalization & ranking", () => {
    it("normalizes valid and invalid severity strings", () => {
      expect(normalizeSeverity("critical")).toBe("CRITICAL");
      expect(normalizeSeverity("HIGH")).toBe("HIGH");
      expect(normalizeSeverity("Medium")).toBe("MEDIUM");
      expect(normalizeSeverity("low")).toBe("LOW");
      expect(normalizeSeverity("info")).toBe("INFO");
      expect(normalizeSeverity("invalid")).toBe("NONE");
      expect(normalizeSeverity(undefined as any)).toBe("NONE");
    });

    it("identifies highest severity from a collection", () => {
      expect(calculateHighestSeverity(["low", "medium", "high"])).toBe("HIGH");
      expect(calculateHighestSeverity(["low", "critical", "medium"])).toBe("CRITICAL");
      expect(calculateHighestSeverity(["info", "low"])).toBe("LOW");
      expect(calculateHighestSeverity([])).toBe("NONE");
    });
  });

  describe("Build quality gate evaluation (shouldFailBuild)", () => {
    it("fails when highest severity meets or exceeds threshold", () => {
      expect(shouldFailBuild("HIGH", "high")).toBe(true);
      expect(shouldFailBuild("CRITICAL", "high")).toBe(true);
      expect(shouldFailBuild("CRITICAL", "critical")).toBe(true);
      expect(shouldFailBuild("HIGH", "critical")).toBe(false);
      expect(shouldFailBuild("MEDIUM", "high")).toBe(false);
      expect(shouldFailBuild("LOW", "medium")).toBe(false);
      expect(shouldFailBuild("MEDIUM", "medium")).toBe(true);
    });

    it('never fails when fail threshold is "none"', () => {
      expect(shouldFailBuild("CRITICAL", "none")).toBe(false);
      expect(shouldFailBuild("HIGH", "none")).toBe(false);
      expect(shouldFailBuild("NONE", "none")).toBe(false);
    });
  });

  describe("SARIF summary parsing", () => {
    it("parses findings count and highest severity from SARIF 2.1.0 report", () => {
      const sampleSarif = {
        version: "2.1.0",
        runs: [
          {
            results: [
              { ruleId: "rule-1", level: "warning", message: { text: "Medium issue" } },
              { ruleId: "rule-2", level: "error", message: { text: "High issue" } },
              { ruleId: "rule-3", level: "note", message: { text: "Low issue" } },
            ],
          },
        ],
      };

      const summary = parseSarifSummary(sampleSarif);
      expect(summary.totalFindings).toBe(3);
      expect(summary.highestSeverity).toBe("HIGH");
      expect(summary.severities).toEqual(["MEDIUM", "HIGH", "LOW"]);
    });

    it("handles empty or invalid SARIF documents safely", () => {
      expect(parseSarifSummary({ runs: [] }).totalFindings).toBe(0);
      expect(parseSarifSummary("{ bad json").totalFindings).toBe(0);
    });
  });

  describe("SVG Badge Generation (generateActionBadgeSvg)", () => {
    it("generates a valid SVG badge in passing state", () => {
      const svg = generateActionBadgeSvg({
        totalFindings: 0,
        highestSeverity: "NONE",
        style: "status",
      });

      expect(svg).toMatch(/^<svg xmlns="http:\/\/www.w3.org\/2000\/svg"/);
      expect(svg).toContain("</svg>");
      expect(svg).toContain("SecureFlow");
      expect(svg).toContain("passing");
      expect(svg).toContain(BADGE_COLORS.passing);
      expect(svg).toContain('role="img"');
      expect(svg).toContain('aria-label="SecureFlow: passing"');
      expect(svg).toContain("<title>SecureFlow: passing</title>");
    });

    it("generates findings count badge in findings style", () => {
      const svg = generateActionBadgeSvg({
        totalFindings: 4,
        highestSeverity: "HIGH",
        style: "findings",
      });

      expect(svg).toContain("4 findings");
      expect(svg).toContain(BADGE_COLORS.HIGH);
      expect(svg).toContain('aria-label="SecureFlow: 4 findings"');
    });

    it("handles singular 1 finding in findings style", () => {
      const svg = generateActionBadgeSvg({
        totalFindings: 1,
        highestSeverity: "MEDIUM",
        style: "findings",
      });

      expect(svg).toContain("1 finding");
      expect(svg).toContain(BADGE_COLORS.MEDIUM);
    });

    it("generates severity badge in severity style", () => {
      const svgCritical = generateActionBadgeSvg({
        totalFindings: 2,
        highestSeverity: "CRITICAL",
        style: "severity",
      });
      expect(svgCritical).toContain("critical");
      expect(svgCritical).toContain(BADGE_COLORS.CRITICAL);

      const svgLow = generateActionBadgeSvg({
        totalFindings: 1,
        highestSeverity: "LOW",
        style: "severity",
      });
      expect(svgLow).toContain("low");
      expect(svgLow).toContain(BADGE_COLORS.LOW);
    });

    it("generates error badge in error state", () => {
      const svg = generateActionBadgeSvg({
        isError: true,
      });

      expect(svg).toMatch(/^<svg xmlns="http:\/\/www.w3.org\/2000\/svg"/);
      expect(svg).toContain("error");
      expect(svg).toContain(BADGE_COLORS.error);
      expect(svg).toContain('aria-label="SecureFlow: error"');
      expect(svg).toContain("<title>SecureFlow: error</title>");
    });

    it("is readable without color (contains explicit readable text and ARIA label)", () => {
      const svg = generateActionBadgeSvg({
        totalFindings: 3,
        highestSeverity: "HIGH",
        failed: true,
        style: "status",
      });

      expect(svg).toContain("failed");
      expect(svg).toContain('aria-label="SecureFlow: failed"');
      expect(svg).toContain("<title>SecureFlow: failed</title>");
    });
  });

  describe("writeBadgeFile helper", () => {
    let tempDir: string;

    beforeEach(() => {
      tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "secureflow-badge-test-"));
    });

    afterEach(() => {
      if (fs.existsSync(tempDir)) {
        fs.rmSync(tempDir, { recursive: true, force: true });
      }
    });

    it("writes badge SVG file and creates directories automatically", () => {
      const targetPath = path.join(tempDir, "deep", "nested", "badge.svg");
      const svg = writeBadgeFile({
        badgeFile: targetPath,
        totalFindings: 2,
        highestSeverity: "HIGH",
        style: "findings",
      });

      expect(fs.existsSync(targetPath)).toBe(true);
      const fileContent = fs.readFileSync(targetPath, "utf-8");
      expect(fileContent).toBe(svg);
      expect(fileContent).toContain("2 findings");
    });
  });

  describe("Comment body formatting", () => {
    it("formats sticky PR comment with hidden marker, commit SHA, and metric table", () => {
      const body = formatActionCommentBody({
        commitSha: "a1b2c3d4e5f6",
        scanTime: "2026-11-25T22:30:00Z",
        totalFindings: 2,
        highestSeverity: "HIGH",
        failThreshold: "high",
        failed: true,
        reportPath: "secureflow-results.sarif",
      });

      expect(body).toContain(SECUREFLOW_ACTION_MARKER);
      expect(body).toContain("### 🛡️ SecureFlow Security Report");
      expect(body).toContain("Scanned commit: `a1b2c3d4e5f6`");
      expect(body).toContain("Scan time: `2026-11-25T22:30:00Z`");
      expect(body).toContain("| **Total Findings** | `2` |");
      expect(body).toContain("| **Highest Severity** | `HIGH` |");
      expect(body).toContain("| **Fail Threshold** | `HIGH` |");
      expect(body).toContain("❌ Failed");
      expect(body).toContain("secureflow-results.sarif");
    });

    it("formats clean success message when zero findings exist", () => {
      const body = formatActionCommentBody({
        commitSha: "123456",
        scanTime: "2026-11-25T22:30:00Z",
        totalFindings: 0,
        highestSeverity: "NONE",
        failThreshold: "high",
        failed: false,
        reportPath: "",
      });

      expect(body).toContain("✅ Passed");
      expect(body).toContain("No security vulnerabilities or secret leaks detected");
    });
  });

  describe("GitHub step outputs & Badge creation in run()", () => {
    let tempDir: string;
    let tempOutput: string;

    beforeEach(() => {
      tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "secureflow-action-test-"));
      tempOutput = path.join(tempDir, "github-output.txt");
      process.env.GITHUB_OUTPUT = tempOutput;
    });

    afterEach(() => {
      delete process.env.GITHUB_OUTPUT;
      delete process.env.INPUT_BADGE_FILE;
      delete process.env.INPUT_GENERATE_BADGE;
      delete process.env.INPUT_BADGE_STYLE;
      delete process.env.INPUT_OUTPUT;
      delete process.env.INPUT_FORMAT;
      delete process.env.INPUT_FAIL_THRESHOLD;
      if (fs.existsSync(tempDir)) {
        fs.rmSync(tempDir, { recursive: true, force: true });
      }
    });

    it("writes key-value step outputs including badge-file to $GITHUB_OUTPUT", () => {
      writeGithubOutputs({
        "total-findings": 3,
        "highest-severity": "HIGH",
        "has-findings": "true",
        "sarif-file": "secureflow-results.sarif",
        "badge-file": "secureflow-badge.svg",
      });

      const content = fs.readFileSync(tempOutput, "utf-8");
      expect(content).toContain("total-findings=3\n");
      expect(content).toContain("highest-severity=HIGH\n");
      expect(content).toContain("has-findings=true\n");
      expect(content).toContain("sarif-file=secureflow-results.sarif\n");
      expect(content).toContain("badge-file=secureflow-badge.svg\n");
    });

    it("writes badge SVG file to disk when badge-file input is set in run()", async () => {
      const badgeFilePath = path.join(tempDir, "subfolder", "badge.svg");
      const sarifFilePath = path.join(tempDir, "test.sarif");

      fs.writeFileSync(
        sarifFilePath,
        JSON.stringify({
          version: "2.1.0",
          runs: [
            {
              results: [{ ruleId: "r1", level: "error", message: { text: "err" } }],
            },
          ],
        }),
      );

      process.env.INPUT_OUTPUT = sarifFilePath;
      process.env.INPUT_FORMAT = "sarif";
      process.env.INPUT_BADGE_FILE = badgeFilePath;
      process.env.INPUT_BADGE_STYLE = "findings";
      process.env.INPUT_FAIL_THRESHOLD = "none";

      const exitSpy = vi.spyOn(process, "exit").mockImplementation((() => {}) as any);

      await run({ executeCommand: (() => Buffer.from("")) as any });

      expect(fs.existsSync(badgeFilePath)).toBe(true);
      const svg = fs.readFileSync(badgeFilePath, "utf-8");
      expect(svg).toContain("1 finding");
      expect(svg).toContain("</svg>");

      const githubOutput = fs.readFileSync(tempOutput, "utf-8");
      expect(githubOutput).toContain(`badge-file=${badgeFilePath}`);

      exitSpy.mockRestore();
    });
  });

  describe("Pull request sticky comment API", () => {
    beforeEach(() => {
      vi.restoreAllMocks();
    });

    it("updates existing comment if comment with marker already exists", async () => {
      const fetchMock = vi
        .fn()
        // 1. GET listComments
        .mockResolvedValueOnce({
          ok: true,
          json: async () => [{ id: 99, body: `${SECUREFLOW_ACTION_MARKER}\nOld report` }],
        })
        // 2. PATCH updateComment
        .mockResolvedValueOnce({
          ok: true,
        });

      globalThis.fetch = fetchMock;

      const success = await postOrUpdatePRComment({
        token: "ghp_secret",
        repository: "owner/repo",
        prNumber: 42,
        body: "Updated comment",
      });

      expect(success).toBe(true);
      expect(fetchMock).toHaveBeenCalledTimes(2);
      expect(fetchMock.mock.calls[1][0]).toContain("/issues/comments/99");
      expect(fetchMock.mock.calls[1][1].method).toBe("PATCH");
    });

    it("creates a new comment if none exists", async () => {
      const fetchMock = vi
        .fn()
        // 1. GET listComments returns empty
        .mockResolvedValueOnce({
          ok: true,
          json: async () => [],
        })
        // 2. POST createComment
        .mockResolvedValueOnce({
          ok: true,
        });

      globalThis.fetch = fetchMock;

      const success = await postOrUpdatePRComment({
        token: "ghp_secret",
        repository: "owner/repo",
        prNumber: 42,
        body: "New comment",
      });

      expect(success).toBe(true);
      expect(fetchMock).toHaveBeenCalledTimes(2);
      expect(fetchMock.mock.calls[1][0]).toContain("/issues/42/comments");
      expect(fetchMock.mock.calls[1][1].method).toBe("POST");
    });
  });
});
