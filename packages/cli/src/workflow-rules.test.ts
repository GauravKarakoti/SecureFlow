import { describe, it, expect } from "vitest";
import fs from "fs";
import path from "path";
import {
  isWorkflowFile,
  scanWorkflowFile,
  WORKFLOW_RULE_IDS,
  extractWorkflowLines,
} from "./workflow-rules.js";
import { scanFile } from "./scanner.js";

const FIXTURES_DIR = path.join(__dirname, "fixtures", "workflows");

function readFixture(name: string): string {
  return fs.readFileSync(path.join(FIXTURES_DIR, name), "utf-8");
}

describe("CI Workflow Security Rules for SecureFlow CLI (#2002)", () => {
  describe("isWorkflowFile", () => {
    it("matches files under .github/workflows with .yml or .yaml extension", () => {
      expect(isWorkflowFile(".github/workflows/ci.yml")).toBe(true);
      expect(isWorkflowFile(".github/workflows/deploy.yaml")).toBe(true);
      expect(isWorkflowFile(".github/workflows/test.YML")).toBe(true);
      expect(isWorkflowFile("./.github/workflows/ci.yml")).toBe(true);
      expect(isWorkflowFile(".github\\workflows\\ci.yml")).toBe(true);
    });

    it("scans workflows folder by default (.github/workflows, workflows, .workflows)", () => {
      expect(isWorkflowFile("workflows/ci.yml")).toBe(true);
      expect(isWorkflowFile("workflows/deploy.yaml")).toBe(true);
      expect(isWorkflowFile("./workflows/test.yml")).toBe(true);
      expect(isWorkflowFile(".workflows/pipeline.yaml")).toBe(true);
    });

    it("rejects files outside workflow folders", () => {
      expect(isWorkflowFile("src/app.ts")).toBe(false);
      expect(isWorkflowFile("other/ci.yml")).toBe(false);
      expect(isWorkflowFile(".github/actions/setup/action.yml")).toBe(false);
      expect(isWorkflowFile(".github/workflows/notes.txt")).toBe(false);
      expect(isWorkflowFile("")).toBe(false);
    });
  });

  describe("Rule 1: pull_request_target with PR head checkout", () => {
    const vulnContent = readFixture("rule1-pr-target-checkout.vulnerable.yml");
    const safeContent = readFixture("rule1-pr-target-checkout.safe.yml");

    it("flags vulnerable pull_request_target head checkout with CRITICAL severity and line number", () => {
      const violations = scanWorkflowFile(".github/workflows/pr-target.yml", vulnContent);
      const targetViolations = violations.filter(
        (v) => v.ruleId === WORKFLOW_RULE_IDS.PULL_REQUEST_TARGET_CHECKOUT,
      );

      expect(targetViolations.length).toBeGreaterThan(0);
      const violation = targetViolations[0];
      expect(violation.severity).toBe("CRITICAL");
      expect(violation.line).toBe(16);
      expect(violation.text).toContain("github.event.pull_request.head.sha");
      expect(violation.reason).toContain("pull_request_target");
      expect(violation.guidance).toContain("Do not checkout untrusted PR head");
    });

    it("passes safe pull_request_target checking out base branch without head ref", () => {
      const violations = scanWorkflowFile(".github/workflows/pr-target.yml", safeContent);
      const targetViolations = violations.filter(
        (v) => v.ruleId === WORKFLOW_RULE_IDS.PULL_REQUEST_TARGET_CHECKOUT,
      );
      expect(targetViolations.length).toBe(0);
      expect(violations.length).toBe(0);
    });
  });

  describe("Rule 2: Untrusted event fields inside run: steps (script injection)", () => {
    const vulnContent = readFixture("rule2-script-injection.vulnerable.yml");
    const safeContent = readFixture("rule2-script-injection.safe.yml");

    it("flags vulnerable inline expression injection with HIGH severity and line number", () => {
      const violations = scanWorkflowFile(".github/workflows/script-inj.yml", vulnContent);
      const targetViolations = violations.filter(
        (v) => v.ruleId === WORKFLOW_RULE_IDS.SCRIPT_INJECTION,
      );

      expect(targetViolations.length).toBeGreaterThan(0);
      const violation = targetViolations[0];
      expect(violation.severity).toBe("HIGH");
      expect(violation.line).toBe(14);
      expect(violation.text).toContain("github.event.issue.title");
      expect(violation.reason).toContain("Direct expansion of untrusted");
      expect(violation.guidance).toContain("environment variable");
    });

    it("flags multi-line block scalar run: script injection", () => {
      const multiline = `name: Multiline
on: [push]
permissions:
  contents: read
jobs:
  run-multi:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo "Starting"
          echo "\${{ github.event.head_commit.message }}"
`;
      const violations = scanWorkflowFile("workflows/multi.yml", multiline);
      const targetViolations = violations.filter(
        (v) => v.ruleId === WORKFLOW_RULE_IDS.SCRIPT_INJECTION,
      );
      expect(targetViolations.length).toBe(1);
      expect(targetViolations[0].line).toBe(11);
    });

    it("passes safe workflow using env: to map event fields before run", () => {
      const violations = scanWorkflowFile(".github/workflows/script-inj.yml", safeContent);
      const targetViolations = violations.filter(
        (v) => v.ruleId === WORKFLOW_RULE_IDS.SCRIPT_INJECTION,
      );
      expect(targetViolations.length).toBe(0);
      expect(violations.length).toBe(0);
    });
  });

  describe("Rule 3: Actions not pinned to a commit SHA", () => {
    const vulnContent = readFixture("rule3-unpinned-action.vulnerable.yml");
    const safeContent = readFixture("rule3-unpinned-action.safe.yml");

    it("flags unpinned actions with MEDIUM severity and line numbers", () => {
      const violations = scanWorkflowFile(".github/workflows/unpinned.yml", vulnContent);
      const targetViolations = violations.filter(
        (v) => v.ruleId === WORKFLOW_RULE_IDS.UNPINNED_ACTION,
      );

      expect(targetViolations.length).toBe(2);
      expect(targetViolations[0].severity).toBe("MEDIUM");
      expect(targetViolations[0].line).toBe(14);
      expect(targetViolations[0].text).toContain("actions/checkout@v4");
      expect(targetViolations[0].guidance).toContain("immutable 40-character commit SHA");

      expect(targetViolations[1].severity).toBe("MEDIUM");
      expect(targetViolations[1].line).toBe(16);
      expect(targetViolations[1].text).toContain("actions/setup-node@main");
    });

    it("passes actions pinned to full 40-character commit SHA or local actions", () => {
      const violations = scanWorkflowFile(".github/workflows/pinned.yml", safeContent);
      const targetViolations = violations.filter(
        (v) => v.ruleId === WORKFLOW_RULE_IDS.UNPINNED_ACTION,
      );
      expect(targetViolations.length).toBe(0);
      expect(violations.length).toBe(0);
    });
  });

  describe("Rule 4: Missing or overly broad permissions", () => {
    const writeAllContent = readFixture("rule4-permissions-write-all.vulnerable.yml");
    const missingContent = readFixture("rule4-permissions-missing.vulnerable.yml");
    const safeContent = readFixture("rule4-permissions.safe.yml");

    it("flags permissions: write-all with HIGH severity and line number", () => {
      const violations = scanWorkflowFile(".github/workflows/write-all.yml", writeAllContent);
      const targetViolations = violations.filter(
        (v) => v.ruleId === WORKFLOW_RULE_IDS.PERMISSIONS_BROAD_OR_MISSING,
      );

      expect(targetViolations.length).toBeGreaterThan(0);
      expect(targetViolations[0].severity).toBe("HIGH");
      expect(targetViolations[0].line).toBe(6);
      expect(targetViolations[0].text).toContain("permissions: write-all");
      expect(targetViolations[0].guidance).toContain("minimal required permissions");
    });

    it("flags missing permissions block with MEDIUM severity at line 1", () => {
      const violations = scanWorkflowFile(".github/workflows/missing-perm.yml", missingContent);
      const targetViolations = violations.filter(
        (v) => v.ruleId === WORKFLOW_RULE_IDS.PERMISSIONS_BROAD_OR_MISSING,
      );

      expect(targetViolations.length).toBe(1);
      expect(targetViolations[0].severity).toBe("MEDIUM");
      expect(targetViolations[0].line).toBe(1);
      expect(targetViolations[0].guidance).toContain("top-level permissions: block");
    });

    it("passes workflow with explicit least-privilege permissions", () => {
      const violations = scanWorkflowFile(".github/workflows/safe-perm.yml", safeContent);
      const targetViolations = violations.filter(
        (v) => v.ruleId === WORKFLOW_RULE_IDS.PERMISSIONS_BROAD_OR_MISSING,
      );
      expect(targetViolations.length).toBe(0);
      expect(violations.length).toBe(0);
    });
  });

  describe("scanFile integration with CI workflow rules", () => {
    it("scans workflows folder by default in scanFile()", () => {
      const vulnWorkflow = readFixture("rule3-unpinned-action.vulnerable.yml");
      const result = scanFile("workflows/ci.yml", vulnWorkflow);

      expect(result.violations.length).toBe(2);
      expect(result.violations[0].ruleId).toBe(WORKFLOW_RULE_IDS.UNPINNED_ACTION);
      expect(result.violations[0].line).toBe(14);
      expect(result.violations[1].ruleId).toBe(WORKFLOW_RULE_IDS.UNPINNED_ACTION);
      expect(result.violations[1].line).toBe(16);
    });

    it("produces zero violations for safe workflow in scanFile()", () => {
      const safeWorkflow = readFixture("rule4-permissions.safe.yml");
      const result = scanFile(".github/workflows/ci.yml", safeWorkflow);

      expect(result.violations.length).toBe(0);
    });
  });
});
