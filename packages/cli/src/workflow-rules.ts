/**
 * CI Workflow Security Rules for SecureFlow CLI (#2002).
 *
 * Scans workflow files under `.github/workflows/` or `workflows/` by default
 * for high-risk CI security antipatterns:
 *  1. Action not pinned to a full commit SHA (mutable tags or branches)
 *  2. pull_request_target trigger combined with checking out the PR head
 *  3. Overly broad (write-all) or missing permissions block
 *  4. Untrusted event context fields used directly inside run: steps
 *
 * Each finding reports rule ID, line number, severity, explanation, and an example fix.
 */

import type { Severity, Violation } from "./scanner.js";

export const WORKFLOW_RULE_IDS = {
  UNPINNED_ACTION: "WORKFLOW-UNPINNED-ACTION",
  PULL_REQUEST_TARGET_CHECKOUT: "WORKFLOW-PR-TARGET-CHECKOUT",
  PERMISSIONS_BROAD_OR_MISSING: "WORKFLOW-PERMISSIONS-BROAD-OR-MISSING",
  SCRIPT_INJECTION: "WORKFLOW-SCRIPT-INJECTION",
} as const;

export interface WorkflowRuleDefinition {
  id: string;
  name: string;
  severity: Severity;
  description: string;
  exampleFix: string;
}

export const RULE_UNPINNED_ACTION: WorkflowRuleDefinition = {
  id: WORKFLOW_RULE_IDS.UNPINNED_ACTION,
  name: "Action not pinned to full commit SHA",
  severity: "MEDIUM",
  description:
    "Action is referenced by a mutable tag or branch rather than an immutable 40-character commit SHA, exposing workflows to supply-chain attacks if the tag is modified or compromised.",
  exampleFix:
    "Pin action to an immutable 40-character commit SHA: uses: <action>@<40-char-sha> # <version>",
};

export const RULE_PULL_REQUEST_TARGET_CHECKOUT: WorkflowRuleDefinition = {
  id: WORKFLOW_RULE_IDS.PULL_REQUEST_TARGET_CHECKOUT,
  name: "PR target trigger with PR head checkout",
  severity: "CRITICAL",
  description:
    "pull_request_target runs with base repository permissions and secrets; checking out the untrusted PR head allows arbitrary code execution with secret access.",
  exampleFix:
    "Do not checkout untrusted PR head in pull_request_target; switch trigger to pull_request or checkout the base branch without head ref.",
};

export const RULE_PERMISSIONS_BROAD_OR_MISSING: WorkflowRuleDefinition = {
  id: WORKFLOW_RULE_IDS.PERMISSIONS_BROAD_OR_MISSING,
  name: "Missing or overly broad permissions",
  severity: "HIGH",
  description:
    "Workflow specifies broad permissions: write-all or omits top-level permissions, inheriting default repository write access.",
  exampleFix:
    "Define explicit minimal permissions at the workflow or job level (e.g. permissions: contents: read).",
};

export const RULE_SCRIPT_INJECTION: WorkflowRuleDefinition = {
  id: WORKFLOW_RULE_IDS.SCRIPT_INJECTION,
  name: "Untrusted event field in run step",
  severity: "HIGH",
  description:
    "Direct expansion of untrusted ${{ github.event.* }} inside run: allows attacker-controlled payload to escape string bounds and execute arbitrary commands.",
  exampleFix:
    "Pass ${{ github.event... }} to an environment variable in env: and reference the environment variable inside run: instead.",
};

export const WORKFLOW_RULES: Record<string, WorkflowRuleDefinition> = {
  [WORKFLOW_RULE_IDS.UNPINNED_ACTION]: RULE_UNPINNED_ACTION,
  [WORKFLOW_RULE_IDS.PULL_REQUEST_TARGET_CHECKOUT]: RULE_PULL_REQUEST_TARGET_CHECKOUT,
  [WORKFLOW_RULE_IDS.PERMISSIONS_BROAD_OR_MISSING]: RULE_PERMISSIONS_BROAD_OR_MISSING,
  [WORKFLOW_RULE_IDS.SCRIPT_INJECTION]: RULE_SCRIPT_INJECTION,
};

export interface WorkflowLine {
  number: number;
  content: string;
}

/**
 * Checks whether a given path is a CI workflow file.
 * Matches files under `.github/workflows/`, `workflows/`, or `.workflows/` with .yml or .yaml extension.
 */
export function isWorkflowFile(filePath: string): boolean {
  if (!filePath) return false;
  const normalized = filePath.replace(/\\/g, "/").replace(/^\.?\//, "");
  return (
    (normalized.startsWith(".github/workflows/") ||
      normalized.startsWith("workflows/") ||
      normalized.startsWith(".workflows/")) &&
    (normalized.toLowerCase().endsWith(".yml") || normalized.toLowerCase().endsWith(".yaml"))
  );
}

/**
 * Splits raw workflow file content into numbered lines.
 */
export function extractWorkflowLines(content: string): WorkflowLine[] {
  if (!content) return [];
  const rawLines = content.split(/\r?\n/);
  return rawLines.map((lineContent, index) => ({
    number: index + 1,
    content: lineContent,
  }));
}

/**
 * Rule: Flags pull_request_target combined with checkout of the PR head.
 */
export function checkPullRequestTargetCheckout(
  lines: WorkflowLine[],
): Violation[] {
  // 1. Verify if pull_request_target trigger is configured
  let hasPrTargetTrigger = false;
  let inOnSection = false;
  let onIndent = -1;

  for (const line of lines) {
    const trimmed = line.content.trim();
    if (trimmed.startsWith("#")) continue;

    if (/^on\s*:\s*.*?\bpull_request_target\b/i.test(trimmed)) {
      hasPrTargetTrigger = true;
      break;
    }

    const onMatch = line.content.match(/^(\s*)on\s*:\s*$/i);
    if (onMatch && onMatch[1] !== undefined) {
      inOnSection = true;
      onIndent = onMatch[1].length;
      continue;
    }

    if (inOnSection) {
      const currentIndent = line.content.match(/^(\s*)/)?.[1]?.length ?? 0;
      if (trimmed.length > 0 && currentIndent <= onIndent) {
        inOnSection = false;
      } else if (/\bpull_request_target\b/i.test(trimmed)) {
        hasPrTargetTrigger = true;
        break;
      }
    }
  }

  if (!hasPrTargetTrigger) return [];

  // 2. Check for checkout of PR head
  const violations: Violation[] = [];
  const def = RULE_PULL_REQUEST_TARGET_CHECKOUT;

  for (const line of lines) {
    const trimmed = line.content.trim();
    if (trimmed.startsWith("#")) continue;

    const isHeadRef =
      /(?:ref|repository)\s*:\s*.*?(?:\${{\s*)?(?:github\.event\.pull_request\.head|github\.head_ref)/i.test(
        trimmed,
      );

    if (isHeadRef) {
      violations.push({
        line: line.number,
        text: trimmed,
        reason: def.description,
        severity: def.severity,
        ruleId: def.id,
        guidance: def.exampleFix,
      });
    }
  }

  return violations;
}

/**
 * Rule: Flags ${{ github.event.* }} directly used inside run: steps (script injection).
 */
export function checkScriptInjection(
  lines: WorkflowLine[],
): Violation[] {
  const violations: Violation[] = [];
  const def = RULE_SCRIPT_INJECTION;
  let inRunBlock = false;
  let runIndent = -1;

  const eventExprRegex = /\$\{\{\s*github\.event(?:\.[a-zA-Z0-9_\-\[\]\.\'\"]+)?\s*\}\}/i;

  for (const line of lines) {
    const trimmed = line.content.trim();
    if (trimmed.startsWith("#")) continue;

    const singleRunMatch = line.content.match(/^(\s*)(?:-\s+)?run\s*:\s*(.+)$/i);
    if (singleRunMatch && singleRunMatch[1] !== undefined && singleRunMatch[2] !== undefined) {
      const indent = singleRunMatch[1].length;
      const command = singleRunMatch[2].trim();

      if (/^[|>][-+]?\s*$/.test(command)) {
        inRunBlock = true;
        runIndent = indent;
        continue;
      }

      if (eventExprRegex.test(command)) {
        violations.push({
          line: line.number,
          text: trimmed,
          reason: def.description,
          severity: def.severity,
          ruleId: def.id,
          guidance: def.exampleFix,
        });
      }
      continue;
    }

    if (inRunBlock) {
      const indent = line.content.match(/^(\s*)/)?.[1]?.length ?? 0;
      if (trimmed.length > 0 && indent <= runIndent) {
        inRunBlock = false;
      } else if (trimmed.length > 0) {
        if (eventExprRegex.test(line.content)) {
          violations.push({
            line: line.number,
            text: trimmed,
            reason: def.description,
            severity: def.severity,
            ruleId: def.id,
            guidance: def.exampleFix,
          });
        }
      }
    }
  }

  return violations;
}

/**
 * Rule: Flags actions not pinned to a full 40-character commit SHA.
 */
export function checkUnpinnedActions(
  lines: WorkflowLine[],
): Violation[] {
  const violations: Violation[] = [];
  const def = RULE_UNPINNED_ACTION;

  for (const line of lines) {
    const trimmed = line.content.trim();
    if (trimmed.startsWith("#")) continue;

    const usesMatch = line.content.match(/^\s*(?:-\s+)?uses\s*:\s*([^#\s]+)/i);
    if (!usesMatch || usesMatch[1] === undefined) continue;

    const target = usesMatch[1].trim();
    // Skip local actions (./) or docker images (docker://)
    if (target.startsWith("./") || target.startsWith("docker://")) {
      continue;
    }

    const atIndex = target.indexOf("@");
    if (atIndex === -1) {
      violations.push({
        line: line.number,
        text: trimmed,
        reason: `Action '${target}' is not pinned to a full 40-character commit SHA.`,
        severity: def.severity,
        ruleId: def.id,
        guidance: `Pin action to an immutable 40-character commit SHA: uses: ${target}@<commit-sha>`,
      });
      continue;
    }

    const actionName = target.slice(0, atIndex);
    const ref = target.slice(atIndex + 1);

    if (!/^[0-9a-fA-F]{40}$/.test(ref)) {
      violations.push({
        line: line.number,
        text: trimmed,
        reason: `Action '${actionName}' is not pinned to a full 40-character commit SHA (found mutable ref '@${ref}').`,
        severity: def.severity,
        ruleId: def.id,
        guidance: `Pin action to an immutable 40-character commit SHA: uses: ${actionName}@<commit-sha> # ${ref}`,
      });
    }
  }

  return violations;
}

/**
 * Rule: Flags permissions: write-all or missing top-level permissions block.
 */
export function checkWorkflowPermissions(
  lines: WorkflowLine[],
): Violation[] {
  const violations: Violation[] = [];
  const def = RULE_PERMISSIONS_BROAD_OR_MISSING;

  let hasPermissions = false;

  for (const line of lines) {
    const trimmed = line.content.trim();
    if (trimmed.startsWith("#")) continue;

    if (/^\s*permissions\s*:\s*(?:["']?write-all["']?)\b/i.test(line.content)) {
      hasPermissions = true;
      violations.push({
        line: line.number,
        text: trimmed,
        reason: "Workflow specifies overly broad 'permissions: write-all'.",
        severity: "HIGH",
        ruleId: def.id,
        guidance:
          "Specify minimal required permissions (e.g. permissions: contents: read) instead of write-all.",
      });
      continue;
    }

    if (/^\s*permissions\s*:/i.test(line.content)) {
      hasPermissions = true;
    }
  }

  if (!hasPermissions) {
    const firstLine = lines.find((l) => l.content.trim().length > 0);
    const lineNum = firstLine ? firstLine.number : 1;
    const textSnippet = firstLine ? firstLine.content.trim() : "Workflow missing permissions";

    violations.push({
      line: lineNum,
      text: textSnippet,
      reason:
        "Workflow does not declare explicit permissions, defaulting to repository-level write access.",
      severity: "MEDIUM",
      ruleId: def.id,
      guidance:
        "Add a top-level permissions: block with minimal required scopes (e.g. permissions: contents: read).",
    });
  }

  return violations;
}

/**
 * Scans a workflow file's content and returns all security rule violations.
 */
export function scanWorkflowFile(
  filePath: string,
  content: string,
): Violation[] {
  if (!isWorkflowFile(filePath)) {
    return [];
  }

  const lines = extractWorkflowLines(content);
  if (lines.length === 0) {
    return [];
  }

  const violations: Violation[] = [
    ...checkPullRequestTargetCheckout(lines),
    ...checkScriptInjection(lines),
    ...checkUnpinnedActions(lines),
    ...checkWorkflowPermissions(lines),
  ];

  // Return violations sorted deterministically by line number
  return violations.sort((a, b) => a.line - b.line);
}
