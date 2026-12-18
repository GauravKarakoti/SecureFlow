/**
 * Unified Exporters for SecureFlow CLI (#1095, #2021)
 *
 * Provides a common Exporter interface and formatters for CSV, Markdown,
 * HTML, SARIF, and JUnit XML formats with robust security escaping,
 * formula injection prevention, and secret masking.
 */

import type { FileScanResult, FailOnSeverity } from "./scanner.js";
import { formatSarifJson } from "./sarif.js";
import { maskSecrets } from "./secret-masker.js";

// ---------------------------------------------------------------------------
// Escape helpers (from main branch)
// ---------------------------------------------------------------------------

const FORMULA_TRIGGERS = ["=", "+", "-", "@", "\t", "\r"];

/**
 * Escapes a value for safe embedding in a CSV cell per RFC 4180 and CWE-1236.
 */
export function escapeCsv(value: string): string {
  const text = FORMULA_TRIGGERS.some((trigger) => value.startsWith(trigger)) ? `'${value}` : value;
  if (text.includes('"') || text.includes(",") || text.includes("\n") || text.includes("\r")) {
    return `"${text.replace(/"/g, '""')}"`;
  }
  return text;
}

/**
 * Escapes special HTML characters to prevent XSS.
 */
export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/**
 * Escapes characters that break Markdown table syntax.
 */
export function escapeMarkdownTable(value: string): string {
  return value.replace(/\\/g, "\\\\").replace(/\|/g, "\\|").replace(/\r?\n/g, "<br>");
}

/**
 * Wraps a value in a Markdown code span.
 */
export function toMarkdownCodeSpan(value: string): string {
  const text = value.replace(/\r?\n/g, " ").replace(/\|/g, "\\|");
  const runs = [...text.matchAll(/`+/g)].map((m) => m[0].length);
  const fence = "`".repeat(Math.max(0, ...runs) + 1);
  const padding = text.startsWith("`") || text.endsWith("`") ? " " : "";
  return `${fence}${padding}${text}${padding}${fence}`;
}

/**
 * Escapes special characters for XML and removes control characters invalid in XML 1.0 (#2021).
 */
export function escapeXml(value: string): string {
  return (
    value
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&apos;")
      // Remove XML 1.0 disallowed control characters (ASCII 0x00-0x1F except \t 0x09, \n 0x0A, \r 0x0D)
      .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F]/g, "")
  );
}

// ---------------------------------------------------------------------------
// Exporter Interface & Implementations (#1095, #2021)
// ---------------------------------------------------------------------------

export type JunitGroupBy = "file" | "policy";

export interface ExporterOptions {
  failOnThreshold?: FailOnSeverity | null;
  aiFindings?: any[];
  groupBy?: JunitGroupBy;
  policies?: string[];
  [key: string]: unknown;
}

export interface Exporter {
  export(results: FileScanResult[], options?: ExporterOptions): string;
}

export class CsvExporter implements Exporter {
  export(results: FileScanResult[]): string {
    const CSV_HEADERS = "File,Line,Violation,Reason";
    const rows: string[] = [CSV_HEADERS];

    for (const file of results) {
      for (const v of file.violations) {
        const reasonText = v.custom
          ? `[Custom Rule: ${v.ruleId || "custom"}] ${v.reason}`
          : v.reason;
        rows.push(
          [
            escapeCsv(file.path),
            String(v.line),
            escapeCsv(maskSecrets(v.text)),
            escapeCsv(reasonText),
          ].join(","),
        );
      }
    }
    return rows.join("\n") + "\n";
  }
}

export class MarkdownExporter implements Exporter {
  export(results: FileScanResult[]): string {
    // Collect all violations deterministically
    const sortedFiles = [...results].sort((a, b) => a.path.localeCompare(b.path));
    const violations: {
      path: string;
      line: number;
      text: string;
      reason: string;
      severity: string;
      ruleId: string;
    }[] = [];

    let countCritical = 0;
    let countHigh = 0;
    let countMedium = 0;
    let countLow = 0;

    for (const file of sortedFiles) {
      const sortedViolations = [...file.violations].sort((a, b) => a.line - b.line);
      for (const v of sortedViolations) {
        const sev = (v.severity || "HIGH").toUpperCase();
        if (sev === "CRITICAL") countCritical++;
        else if (sev === "HIGH") countHigh++;
        else if (sev === "MEDIUM") countMedium++;
        else countLow++;

        const reasonText = v.custom
          ? `[Custom Rule: ${v.ruleId || "custom"}] ${v.reason}`
          : v.reason;
        violations.push({
          path: file.path,
          line: v.line,
          text: maskSecrets(v.text),
          reason: reasonText,
          severity: sev,
          ruleId: v.ruleId || (v.custom ? "custom" : "console-secret-logging"),
        });
      }
    }

    const lines: string[] = ["# 🛡️ SecureFlow Scan Report", ""];

    // Severity summary counts table
    lines.push("### Summary");
    lines.push("");
    lines.push("| Severity | Count |");
    lines.push("| :--- | :--- |");
    lines.push(`| Critical | ${countCritical} |`);
    lines.push(`| High | ${countHigh} |`);
    lines.push(`| Medium | ${countMedium} |`);
    lines.push(`| Low | ${countLow} |`);
    lines.push(`| **Total** | **${violations.length}** |`);
    lines.push("");

    const longLineFiles = sortedFiles.filter((f) => (f.skippedLongLines ?? 0) > 0);
    if (longLineFiles.length > 0) {
      const totalSkippedLines = longLineFiles.reduce(
        (sum, f) => sum + (f.skippedLongLines ?? 0),
        0,
      );
      lines.push(
        `> ⏭️ Skipped **${totalSkippedLines}** long/minified line${totalSkippedLines === 1 ? "" : "s"} across **${longLineFiles.length}** file${longLineFiles.length === 1 ? "" : "s"} before regex rules:`,
      );
      for (const f of longLineFiles) {
        lines.push(`> - ${escapeMarkdownTable(f.path)} (${f.skippedLongLines} line(s))`);
      }
      lines.push("");
    }

    if (violations.length === 0) {
      lines.push("✅ **No violations detected.**");
      lines.push("");
      return lines.join("\n");
    }

    lines.push(`Found **${violations.length}** violation${violations.length === 1 ? "" : "s"}.`);
    lines.push("");
    lines.push("| Severity | Rule | File:Line | Violation | Reason |");
    lines.push("| --- | --- | --- | --- | --- |");

    for (const v of violations) {
      const severity = v.severity;
      const rule = escapeMarkdownTable(v.ruleId);
      const fileLine = escapeMarkdownTable(`${v.path}:${v.line}`);
      const text = toMarkdownCodeSpan(v.text);
      const reason = escapeMarkdownTable(v.reason);
      lines.push(`| ${severity} | ${rule} | ${fileLine} | ${text} | ${reason} |`);
    }

    lines.push("");

    const suppressedRows = sortedFiles.flatMap((file) =>
      (file.suppressedViolations ?? []).map((s) => ({ path: file.path, s })),
    );
    const rejectedRows = sortedFiles.flatMap((file) =>
      (file.rejectedSuppressions ?? []).map((r) => ({ path: file.path, r })),
    );

    if (suppressedRows.length > 0) {
      lines.push(`### Suppressed Findings (${suppressedRows.length})`);
      lines.push("");
      for (const { path, s } of suppressedRows) {
        const until = s.suppression?.expires ? ` (until ${s.suppression.expires})` : "";
        const reason = escapeMarkdownTable(maskSecrets(s.suppression?.reason || "suppressed"));
        lines.push(
          `- ${escapeMarkdownTable(`${path}:${s.line}`)} (${escapeMarkdownTable(s.ruleId || s.reason)}) — reason: ${reason}${until}`,
        );
      }
      lines.push("");
    }

    if (rejectedRows.length > 0) {
      lines.push(`### Rejected / Expired Suppressions (${rejectedRows.length})`);
      lines.push("");
      for (const { path, r } of rejectedRows) {
        lines.push(
          `- ${escapeMarkdownTable(`${path}:${r.line}`)} — ${escapeMarkdownTable(maskSecrets(r.reason))}`,
        );
      }
      lines.push("");
    }

    return lines.join("\n");
  }
}

export class HtmlExporter implements Exporter {
  export(results: FileScanResult[]): string {
    const violations: { path: string; line: number; text: string; reason: string }[] = [];

    for (const file of results) {
      for (const v of file.violations) {
        const reasonText = v.custom
          ? `[Custom Rule: ${v.ruleId || "custom"}] ${v.reason}`
          : v.reason;
        violations.push({
          path: file.path,
          line: v.line,
          text: maskSecrets(v.text),
          reason: reasonText,
        });
      }
    }

    const tableRows =
      violations.length > 0
        ? violations
            .map(
              (v) =>
                `        <tr>
          <td>${escapeHtml(v.path)}</td>
          <td>${v.line}</td>
          <td><code>${escapeHtml(v.text)}</code></td>
          <td>${escapeHtml(v.reason)}</td>
        </tr>`,
            )
            .join("\n")
        : `        <tr><td colspan="4" class="empty">No violations detected.</td></tr>`;

    return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>SecureFlow Scan Report</title>
  <style>
    *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      background: #f6f8fa;
      color: #24292f;
      padding: 2rem;
      line-height: 1.5;
    }
    h1 { font-size: 1.5rem; margin-bottom: 0.25rem; }
    .meta { color: #57606a; font-size: 0.875rem; margin-bottom: 1.5rem; }
    table {
      width: 100%;
      border-collapse: collapse;
      background: #ffffff;
      border: 1px solid #d0d7de;
      border-radius: 6px;
      overflow: hidden;
    }
    th, td { text-align: left; padding: 0.5rem 0.75rem; border-bottom: 1px solid #d0d7de; }
    th { background: #f6f8fa; font-weight: 600; font-size: 0.875rem; }
    td code { background: #f0f3f6; padding: 0.125rem 0.375rem; border-radius: 3px; font-size: 0.8125rem; }
    tr:last-child td { border-bottom: none; }
    .empty { text-align: center; color: #57606a; padding: 1.5rem; }
    .summary { margin-top: 1rem; font-size: 0.875rem; color: #57606a; }
    @media print { body { background: #fff; padding: 0; } }
  </style>
</head>
<body>
  <h1>SecureFlow Scan Report</h1>
  <p class="meta">Generated by SecureFlow CLI</p>
  <table>
    <thead>
      <tr>
        <th>File</th>
        <th>Line</th>
        <th>Violation</th>
        <th>Reason</th>
      </tr>
    </thead>
    <tbody>
${tableRows}
    </tbody>
  </table>
  <p class="summary">${violations.length} violation${violations.length === 1 ? "" : "s"} found.</p>
</body>
</html>
`;
  }
}

export class SarifExporter implements Exporter {
  export(results: FileScanResult[], options?: ExporterOptions): string {
    return formatSarifJson(results, options);
  }
}

const SEVERITY_RANK: Record<string, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
  NONE: 0,
};

function isBlockingSeverity(severity: string, failOnThreshold?: FailOnSeverity | null): boolean {
  if (failOnThreshold === "NONE") return false;
  const sevUpper = (severity || "HIGH").toUpperCase();
  const sevRank = SEVERITY_RANK[sevUpper] ?? 1;

  if (!failOnThreshold) {
    // Default threshold: HIGH and CRITICAL block
    return sevRank >= 3;
  }
  const thresholdRank = SEVERITY_RANK[failOnThreshold] ?? 3;
  return sevRank >= thresholdRank;
}

/**
 * JUnit XML Exporter (#2021)
 *
 * Produces deterministic JUnit XML test reports adhering to standard JUnit schema,
 * natively consumable by Jenkins, GitLab CI, Azure DevOps, and Bitbucket Pipelines.
 */
interface JunitFindingItem {
  path: string;
  line: number;
  severity: string;
  ruleId: string;
  text: string;
  reason: string;
}

interface JunitSuiteData {
  name: string;
  tests: number;
  failures: number;
  skipped: number;
  testcases: string[];
}

function normalizeAiFinding(af: Record<string, unknown>): JunitFindingItem {
  const path =
    typeof af?.filePath === "string"
      ? af.filePath
      : typeof af?.path === "string"
        ? af.path
        : "ai-findings";
  const line =
    typeof af?.lineNumber === "number" ? af.lineNumber : typeof af?.line === "number" ? af.line : 1;
  const severity = (typeof af?.severity === "string" ? af.severity : "HIGH").toUpperCase();
  const ruleId =
    (typeof af?.policyId === "string" && af.policyId) ||
    (typeof af?.ruleId === "string" && af.ruleId) ||
    (typeof af?.category === "string" && af.category) ||
    "ai-security-review";
  const text =
    (typeof af?.codeSnippet === "string" && af.codeSnippet) ||
    (typeof af?.title === "string" && af.title) ||
    ruleId;
  const reason =
    (typeof af?.description === "string" && af.description) ||
    (typeof af?.title === "string" && af.title) ||
    "AI security finding";
  return { path, line, severity, ruleId, text, reason };
}

function renderJunitTestcase(
  finding: JunitFindingItem,
  classname: string,
  failOnThreshold?: FailOnSeverity | null,
): { xml: string; failed: boolean; skipped: boolean } {
  const sev = (finding.severity || "HIGH").toUpperCase();
  const maskedRuleId = maskSecrets(finding.ruleId);
  const maskedPath = maskSecrets(finding.path);
  const maskedText = maskSecrets(finding.text);
  const maskedReason = maskSecrets(finding.reason);
  const caseName = `[${maskedRuleId}] line ${finding.line}: ${maskedReason}`;
  const blocking = isBlockingSeverity(sev, failOnThreshold);

  if (blocking) {
    const failureMessage = escapeXml(`${maskedReason} (severity: ${sev})`);
    const failureBody = escapeXml(
      `File: ${maskedPath}:${finding.line}\nSeverity: ${sev}\nRule: ${maskedRuleId}\nViolation: ${maskedText}\nReason: ${maskedReason}`,
    );
    return {
      failed: true,
      skipped: false,
      xml:
        `    <testcase name="${escapeXml(caseName)}" classname="${escapeXml(classname)}" time="0.000">\n` +
        `      <failure message="${failureMessage}" type="${escapeXml(sev)}">${failureBody}</failure>\n` +
        `    </testcase>`,
    };
  }

  const advisorySummary = `Advisory ${sev}: ${maskedReason}`;
  const infoBody = escapeXml(
    `[ADVISORY] File: ${maskedPath}:${finding.line}\nSeverity: ${sev}\nRule: ${maskedRuleId}\nViolation: ${maskedText}\nReason: ${maskedReason}`,
  );
  return {
    failed: false,
    skipped: true,
    xml:
      `    <testcase name="${escapeXml(caseName)}" classname="${escapeXml(classname)}" time="0.000">\n` +
      `      <skipped message="${escapeXml(advisorySummary)}" />\n` +
      `      <system-out>${infoBody}</system-out>\n` +
      `    </testcase>`,
  };
}

function buildSuiteFromFindings(
  suiteName: string,
  findings: JunitFindingItem[],
  emptyPassedCaseName: string,
  failOnThreshold?: FailOnSeverity | null,
): JunitSuiteData {
  if (findings.length === 0) {
    return {
      name: suiteName,
      tests: 1,
      failures: 0,
      skipped: 0,
      testcases: [
        `    <testcase name="${escapeXml(emptyPassedCaseName)}" classname="${escapeXml(suiteName)}" time="0.000" />`,
      ],
    };
  }

  let failures = 0;
  let skipped = 0;
  const testcases: string[] = [];

  const sorted = [...findings].sort(
    (a, b) => a.path.localeCompare(b.path) || a.line - b.line || a.ruleId.localeCompare(b.ruleId),
  );
  for (const item of sorted) {
    const rendered = renderJunitTestcase(item, suiteName, failOnThreshold);
    if (rendered.failed) failures += 1;
    if (rendered.skipped) skipped += 1;
    testcases.push(rendered.xml);
  }

  return {
    name: suiteName,
    tests: findings.length,
    failures,
    skipped,
    testcases,
  };
}

/**
 * Exports scan results as standard JUnit XML (#2021, #2648).
 */
export class JunitExporter implements Exporter {
  export(results: FileScanResult[], options?: ExporterOptions): string {
    const sortedFiles = [...results].sort((a, b) => a.path.localeCompare(b.path));
    const failOnThreshold = options?.failOnThreshold;
    const groupBy: JunitGroupBy = options?.groupBy === "policy" ? "policy" : "file";
    const aiFindings = Array.isArray(options?.aiFindings)
      ? options.aiFindings.map(normalizeAiFinding)
      : [];

    const suites: JunitSuiteData[] = [];

    if (groupBy === "policy") {
      const byPolicy = new Map<string, JunitFindingItem[]>();
      if (Array.isArray(options?.policies)) {
        for (const p of options.policies) {
          if (typeof p === "string" && p.trim() && !byPolicy.has(p)) {
            byPolicy.set(p, []);
          }
        }
      }

      const passingOrSkippedFiles: { path: string; skipped?: string }[] = [];
      for (const file of sortedFiles) {
        if (file.violations.length === 0) {
          passingOrSkippedFiles.push({
            path: file.path,
            ...(file.skipped ? { skipped: file.skipped } : {}),
          });
          continue;
        }
        for (const v of file.violations) {
          const ruleId = v.ruleId || (v.custom ? "custom" : "console-secret-logging");
          const list = byPolicy.get(ruleId) ?? [];
          list.push({
            path: file.path,
            line: v.line,
            severity: (v.severity || "HIGH").toUpperCase(),
            ruleId,
            text: v.text,
            reason: v.reason,
          });
          byPolicy.set(ruleId, list);
        }
      }

      for (const af of aiFindings) {
        const list = byPolicy.get(af.ruleId) ?? [];
        list.push(af);
        byPolicy.set(af.ruleId, list);
      }

      const sortedPolicies = [...byPolicy.keys()].sort((a, b) => a.localeCompare(b));
      for (const policyId of sortedPolicies) {
        suites.push(
          buildSuiteFromFindings(
            maskSecrets(policyId),
            byPolicy.get(policyId) ?? [],
            "Policy check: no violations",
            failOnThreshold,
          ),
        );
      }

      if (
        passingOrSkippedFiles.length > 0 &&
        (!options?.policies || options.policies.length === 0)
      ) {
        const cleanTestcases: string[] = [];
        let cleanSkipped = 0;
        for (const file of passingOrSkippedFiles) {
          const safePath = maskSecrets(file.path);
          if (file.skipped) {
            cleanSkipped += 1;
            cleanTestcases.push(
              `    <testcase name="Security scan: skipped" classname="${escapeXml(safePath)}" time="0.000">\n` +
                `      <skipped message="${escapeXml(maskSecrets(file.skipped))}" />\n` +
                `    </testcase>`,
            );
          } else {
            cleanTestcases.push(
              `    <testcase name="Security scan: no violations" classname="${escapeXml(safePath)}" time="0.000" />`,
            );
          }
        }
        suites.push({
          name: "passing-files",
          tests: passingOrSkippedFiles.length,
          failures: 0,
          skipped: cleanSkipped,
          testcases: cleanTestcases,
        });
      }
    } else {
      const aiByFile = new Map<string, JunitFindingItem[]>();
      for (const af of aiFindings) {
        const list = aiByFile.get(af.path) ?? [];
        list.push(af);
        aiByFile.set(af.path, list);
      }

      const seenFiles = new Set<string>();
      for (const file of sortedFiles) {
        seenFiles.add(file.path);
        const safePath = maskSecrets(file.path);
        const fileFindings: JunitFindingItem[] = file.violations.map((v) => ({
          path: file.path,
          line: v.line,
          severity: (v.severity || "HIGH").toUpperCase(),
          ruleId: v.ruleId || (v.custom ? "custom" : "console-secret-logging"),
          text: v.text,
          reason: v.reason,
        }));
        const extraAi = aiByFile.get(file.path);
        if (extraAi) {
          fileFindings.push(...extraAi);
          aiByFile.delete(file.path);
        }

        if (fileFindings.length === 0 && file.skipped) {
          suites.push({
            name: safePath,
            tests: 1,
            failures: 0,
            skipped: 1,
            testcases: [
              `    <testcase name="Security scan: skipped" classname="${escapeXml(safePath)}" time="0.000">\n` +
                `      <skipped message="${escapeXml(maskSecrets(file.skipped))}" />\n` +
                `    </testcase>`,
            ],
          });
          continue;
        }

        suites.push(
          buildSuiteFromFindings(
            safePath,
            fileFindings,
            "Security scan: no violations",
            failOnThreshold,
          ),
        );
      }

      for (const [aiPath, items] of [...aiByFile.entries()].sort((a, b) =>
        a[0].localeCompare(b[0]),
      )) {
        if (seenFiles.has(aiPath)) continue;
        suites.push(
          buildSuiteFromFindings(
            maskSecrets(aiPath),
            items,
            "Security scan: no violations",
            failOnThreshold,
          ),
        );
      }
    }

    const totalTests = suites.reduce((sum, s) => sum + s.tests, 0);
    const totalFailures = suites.reduce((sum, s) => sum + s.failures, 0);
    const totalSkipped = suites.reduce((sum, s) => sum + s.skipped, 0);

    const skippedRootAttr = totalSkipped > 0 ? ` skipped="${totalSkipped}"` : "";
    const xmlLines: string[] = [
      '<?xml version="1.0" encoding="UTF-8"?>',
      `<testsuites name="SecureFlow Security Scan" tests="${totalTests}" failures="${totalFailures}" errors="0"${skippedRootAttr} time="0.000">`,
    ];

    for (const suite of suites) {
      const skippedSuiteAttr = suite.skipped > 0 ? ` skipped="${suite.skipped}"` : "";
      xmlLines.push(
        `  <testsuite name="${escapeXml(suite.name)}" tests="${suite.tests}" failures="${suite.failures}" errors="0"${skippedSuiteAttr} time="0.000">`,
      );
      for (const tc of suite.testcases) {
        xmlLines.push(tc);
      }
      xmlLines.push("  </testsuite>");
    }

    xmlLines.push("</testsuites>");
    xmlLines.push("");

    return xmlLines.join("\n");
  }
}

export interface JunitValidationResult {
  valid: boolean;
  errors: string[];
}

function parseXmlAttributes(attrString: string): {
  attrs: Record<string, string>;
  errors: string[];
} {
  const attrs: Record<string, string> = {};
  const errors: string[] = [];
  const attrRe = /([A-Za-z_][A-Za-z0-9_:-]*)\s*=\s*"([^"]*)"/g;
  let lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = attrRe.exec(attrString)) !== null) {
    const gap = attrString.slice(lastIndex, match.index);
    if (gap.trim().length > 0) {
      errors.push(`Unexpected attribute syntax near "${gap.trim()}"`);
    }
    const name = match[1]!;
    const value = match[2]!;
    if (Object.prototype.hasOwnProperty.call(attrs, name)) {
      errors.push(`Duplicate attribute "${name}"`);
    }
    if (/&(?!amp;|lt;|gt;|quot;|apos;|#\d+;|#x[0-9a-fA-F]+;)/.test(value)) {
      errors.push(`Unescaped '&' in attribute "${name}"`);
    }
    if (value.includes("<")) {
      errors.push(`Unescaped '<' in attribute "${name}"`);
    }
    attrs[name] = value;
    lastIndex = attrRe.lastIndex;
  }
  const trailing = attrString.slice(lastIndex).trim();
  if (trailing.length > 0) {
    errors.push(`Malformed attributes near "${trailing}"`);
  }
  return { attrs, errors };
}

/**
 * Validates XML output against the standard JUnit XML schema (#2648).
 */
export function validateJunitXml(xml: string): JunitValidationResult {
  const errors: string[] = [];

  if (!xml || !xml.trimStart().startsWith('<?xml version="1.0" encoding="UTF-8"?>')) {
    errors.push("Missing XML UTF-8 declaration header");
  }

  if (/[\x00-\x08\x0B\x0C\x0E-\x1F]/.test(xml)) {
    errors.push("Contains disallowed XML 1.0 control characters");
  }

  const body = xml.replace(/^\s*<\?xml[^?]*\?>\s*/, "");
  const tokenRe = /<(\/?)([A-Za-z_][A-Za-z0-9_:-]*)([^>]*?)(\/?)>/g;
  const allowedTags = new Set([
    "testsuites",
    "testsuite",
    "properties",
    "property",
    "testcase",
    "failure",
    "error",
    "skipped",
    "system-out",
    "system-err",
  ]);
  const allowedChildren: Record<string, Set<string>> = {
    testsuites: new Set(["testsuite"]),
    testsuite: new Set(["properties", "testcase", "system-out", "system-err"]),
    properties: new Set(["property"]),
    testcase: new Set(["failure", "error", "skipped", "system-out", "system-err"]),
  };

  interface Frame {
    tag: string;
    attrs: Record<string, string>;
    testcases: number;
    failures: number;
    skipped: number;
  }

  const stack: Frame[] = [];
  let rootSeen = false;
  let lastPos = 0;
  let match: RegExpExecArray | null;

  const isNonNegInt = (v: string | undefined): boolean => typeof v === "string" && /^\d+$/.test(v);
  const isNonNegFloat = (v: string | undefined): boolean =>
    typeof v === "string" && /^\d+(?:\.\d+)?$/.test(v);

  let rootTestsuitesAttrs: Record<string, string> | null = null;
  const parsedSuites: {
    attrs: Record<string, string>;
    testcases: number;
    failures: number;
    skipped: number;
  }[] = [];

  while ((match = tokenRe.exec(body)) !== null) {
    const textChunk = body.slice(lastPos, match.index);
    if (textChunk.includes("<") || textChunk.includes(">")) {
      errors.push("Unescaped '<' or '>' in character data");
    }
    if (/&(?!amp;|lt;|gt;|quot;|apos;|#\d+;|#x[0-9a-fA-F]+;)/.test(textChunk)) {
      errors.push("Unescaped '&' in character data");
    }
    if (stack.length === 0 && textChunk.trim().length > 0) {
      errors.push(`Unexpected text outside root element: "${textChunk.trim()}"`);
    }

    const isClosing = match[1] === "/";
    const tag = match[2]!;
    const rawAttrs = match[3] ?? "";
    const isSelfClosing = match[4] === "/";
    lastPos = tokenRe.lastIndex;

    if (!allowedTags.has(tag)) {
      errors.push(`Unsupported JUnit XML element <${tag}>`);
    }

    if (isClosing) {
      if (isSelfClosing || rawAttrs.trim().length > 0) {
        errors.push(`Malformed closing tag </${tag}>`);
      }
      const popped = stack.pop();
      if (!popped || popped.tag !== tag) {
        errors.push(`Mismatched closing tag </${tag}>`);
      } else if (tag === "testsuite") {
        parsedSuites.push({
          attrs: popped.attrs,
          testcases: popped.testcases,
          failures: popped.failures,
          skipped: popped.skipped,
        });
      }
      continue;
    }

    const { attrs, errors: attrErrors } = parseXmlAttributes(rawAttrs);
    errors.push(...attrErrors);

    if (stack.length === 0) {
      if (rootSeen) {
        errors.push("Multiple root elements found");
      }
      if (tag !== "testsuites") {
        errors.push(`Root element must be <testsuites>, found <${tag}>`);
      }
      rootSeen = true;
      rootTestsuitesAttrs = attrs;
      for (const req of ["tests", "failures", "errors", "time"]) {
        if (!Object.prototype.hasOwnProperty.call(attrs, req)) {
          errors.push(`<testsuites> missing required attribute "${req}"`);
        }
      }
      if (attrs.tests !== undefined && !isNonNegInt(attrs.tests)) {
        errors.push(`<testsuites> invalid tests="${attrs.tests}"`);
      }
      if (attrs.failures !== undefined && !isNonNegInt(attrs.failures)) {
        errors.push(`<testsuites> invalid failures="${attrs.failures}"`);
      }
      if (attrs.errors !== undefined && !isNonNegInt(attrs.errors)) {
        errors.push(`<testsuites> invalid errors="${attrs.errors}"`);
      }
      if (attrs.skipped !== undefined && !isNonNegInt(attrs.skipped)) {
        errors.push(`<testsuites> invalid skipped="${attrs.skipped}"`);
      }
      if (attrs.time !== undefined && !isNonNegFloat(attrs.time)) {
        errors.push(`<testsuites> invalid time="${attrs.time}"`);
      }
    } else {
      const parent = stack[stack.length - 1]!;
      const allowed = allowedChildren[parent.tag];
      if (!allowed || !allowed.has(tag)) {
        errors.push(`Element <${tag}> is not allowed inside <${parent.tag}>`);
      }

      if (tag === "testsuite") {
        for (const req of ["name", "tests", "failures", "errors", "time"]) {
          if (!Object.prototype.hasOwnProperty.call(attrs, req)) {
            errors.push(`<testsuite> missing required attribute "${req}"`);
          }
        }
        if (attrs.tests !== undefined && !isNonNegInt(attrs.tests)) {
          errors.push(`<testsuite> invalid tests="${attrs.tests}"`);
        }
        if (attrs.failures !== undefined && !isNonNegInt(attrs.failures)) {
          errors.push(`<testsuite> invalid failures="${attrs.failures}"`);
        }
        if (attrs.errors !== undefined && !isNonNegInt(attrs.errors)) {
          errors.push(`<testsuite> invalid errors="${attrs.errors}"`);
        }
        if (attrs.skipped !== undefined && !isNonNegInt(attrs.skipped)) {
          errors.push(`<testsuite> invalid skipped="${attrs.skipped}"`);
        }
        if (attrs.time !== undefined && !isNonNegFloat(attrs.time)) {
          errors.push(`<testsuite> invalid time="${attrs.time}"`);
        }
      } else if (tag === "testcase") {
        for (const req of ["name", "classname", "time"]) {
          if (!Object.prototype.hasOwnProperty.call(attrs, req)) {
            errors.push(`<testcase> missing required attribute "${req}"`);
          }
        }
        if (attrs.time !== undefined && !isNonNegFloat(attrs.time)) {
          errors.push(`<testcase> invalid time="${attrs.time}"`);
        }
        if (parent.tag === "testsuite") {
          parent.testcases += 1;
        }
      } else if (tag === "failure" || tag === "error") {
        if (!attrs.message && !attrs.type) {
          errors.push(`<${tag}> should declare a "message" or "type" attribute`);
        }
        if (tag === "failure") {
          const suiteFrame = [...stack].reverse().find((f) => f.tag === "testsuite");
          if (suiteFrame) suiteFrame.failures += 1;
        }
      } else if (tag === "skipped") {
        const suiteFrame = [...stack].reverse().find((f) => f.tag === "testsuite");
        if (suiteFrame) suiteFrame.skipped += 1;
      }
    }

    if (!isSelfClosing) {
      stack.push({ tag, attrs, testcases: 0, failures: 0, skipped: 0 });
    } else if (tag === "testsuite") {
      parsedSuites.push({ attrs, testcases: 0, failures: 0, skipped: 0 });
    }
  }

  const trailingText = body.slice(lastPos).trim();
  if (trailingText.length > 0) {
    errors.push(`Unexpected trailing content after root element: "${trailingText}"`);
  }
  if (!rootSeen) {
    errors.push("Missing <testsuites> root element");
  }
  if (stack.length > 0) {
    errors.push(`Unclosed XML tags: ${stack.map((s) => s.tag).join(", ")}`);
  }

  let sumTests = 0;
  let sumFailures = 0;
  let sumSkipped = 0;
  for (const s of parsedSuites) {
    sumTests += s.testcases;
    sumFailures += s.failures;
    sumSkipped += s.skipped;
    if (s.attrs.tests !== undefined && Number(s.attrs.tests) !== s.testcases) {
      errors.push(
        `<testsuite name="${s.attrs.name ?? ""}"> tests=${s.attrs.tests} does not match ${s.testcases} <testcase> elements`,
      );
    }
    if (s.attrs.failures !== undefined && Number(s.attrs.failures) !== s.failures) {
      errors.push(
        `<testsuite name="${s.attrs.name ?? ""}"> failures=${s.attrs.failures} does not match ${s.failures} <failure> elements`,
      );
    }
    if (s.skipped > 0 && s.attrs.skipped === undefined) {
      errors.push(
        `<testsuite name="${s.attrs.name ?? ""}"> contains <skipped> cases but omits skipped attribute`,
      );
    }
    if (s.attrs.skipped !== undefined && Number(s.attrs.skipped) !== s.skipped) {
      errors.push(
        `<testsuite name="${s.attrs.name ?? ""}"> skipped=${s.attrs.skipped} does not match ${s.skipped} <skipped> elements`,
      );
    }
  }

  if (rootTestsuitesAttrs) {
    if (rootTestsuitesAttrs.tests !== undefined && Number(rootTestsuitesAttrs.tests) !== sumTests) {
      errors.push(`<testsuites> tests=${rootTestsuitesAttrs.tests} does not match sum ${sumTests}`);
    }
    if (
      rootTestsuitesAttrs.failures !== undefined &&
      Number(rootTestsuitesAttrs.failures) !== sumFailures
    ) {
      errors.push(
        `<testsuites> failures=${rootTestsuitesAttrs.failures} does not match sum ${sumFailures}`,
      );
    }
    if (sumSkipped > 0 && rootTestsuitesAttrs.skipped === undefined) {
      errors.push("<testsuites> contains <skipped> cases but omits skipped attribute");
    }
    if (
      rootTestsuitesAttrs.skipped !== undefined &&
      Number(rootTestsuitesAttrs.skipped) !== sumSkipped
    ) {
      errors.push(
        `<testsuites> skipped=${rootTestsuitesAttrs.skipped} does not match sum ${sumSkipped}`,
      );
    }
  }

  return { valid: errors.length === 0, errors };
}

export class JsonExporter implements Exporter {
  export(results: FileScanResult[], options?: ExporterOptions): string {
    const sanitizedFiles = results.map((file) => ({
      path: file.path,
      violations: file.violations.map((v) => ({
        ...v,
        text: maskSecrets(v.text),
      })),
    }));

    const sanitizedAiFindings = options?.aiFindings
      ? options.aiFindings.map((af: any) => ({
          ...af,
          description:
            typeof af.description === "string" ? maskSecrets(af.description) : af.description,
          codeSnippet:
            typeof af.codeSnippet === "string" ? maskSecrets(af.codeSnippet) : af.codeSnippet,
        }))
      : undefined;

    return JSON.stringify(
      {
        results: sanitizedFiles,
        ...(sanitizedAiFindings ? { aiFindings: sanitizedAiFindings } : {}),
      },
      null,
      2,
    );
  }
}

/**
 * Factory function to get the appropriate exporter instance (#1095, #2021).
 */
export function getExporter(format: string): Exporter {
  switch (format.toLowerCase()) {
    case "csv":
      return new CsvExporter();
    case "json":
      return new JsonExporter();
    case "markdown":
    case "md":
      return new MarkdownExporter();
    case "html":
      return new HtmlExporter();
    case "sarif":
      return new SarifExporter();
    case "junit":
      return new JunitExporter();
    default:
      throw new Error(`Unsupported export format: ${format}`);
  }
}
