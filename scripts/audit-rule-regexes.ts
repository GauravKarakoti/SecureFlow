import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { analyzeRegexForRedos } from "../src/lib/rules/redos-rules";

export interface RegexAuditIssue {
  file: string;
  line: number;
  column: number;
  kind: "literal" | "RegExp";
  pattern: string;
  reason: string;
  detail: string;
}

export interface RegexAuditSummary {
  filesScanned: number;
  patternsScanned: number;
  issues: RegexAuditIssue[];
}

const DEFAULT_SCAN_TARGETS = [
  "src/lib/rules",
  "src/lib/armor/precheck.ts",
  "src/lib/armor/secret-detector.ts",
  "src/lib/armor/fingerprint.ts",
  "src/lib/armor/secret-masking.ts",
  "src/lib/armor/inline-suppression.ts",
];

function collectTargetFiles(targets: readonly string[], rootDir: string): string[] {
  const result: string[] = [];

  const walk = (absPath: string) => {
    if (!fs.existsSync(absPath)) return;
    const stat = fs.statSync(absPath);
    if (stat.isDirectory()) {
      for (const entry of fs.readdirSync(absPath, { withFileTypes: true })) {
        if (
          entry.name === "fixtures" ||
          entry.name === "__tests__" ||
          entry.name === "node_modules"
        ) {
          continue;
        }
        walk(path.join(absPath, entry.name));
      }
      return;
    }

    if (
      absPath.endsWith(".ts") &&
      !absPath.endsWith(".test.ts") &&
      !absPath.endsWith(".spec.ts") &&
      !absPath.endsWith(".d.ts")
    ) {
      result.push(absPath);
    }
  };

  for (const target of targets) {
    walk(path.resolve(rootDir, target));
  }

  return Array.from(new Set(result)).sort();
}

/**
 * Inspects a TypeScript file for potentially catastrophic regular expressions (CWE-1333)
 * across regex literals and static `RegExp(...)` constructor arguments.
 */
export function auditSourceForUnsafeRegexes(
  filePath: string,
  content: string,
): { patternsScanned: number; issues: RegexAuditIssue[] } {
  const sf = ts.createSourceFile(filePath, content, ts.ScriptTarget.Latest, true);
  let patternsScanned = 0;
  const issues: RegexAuditIssue[] = [];

  const inspectPattern = (pattern: string, node: ts.Node, kind: "literal" | "RegExp") => {
    patternsScanned += 1;
    const analysis = analyzeRegexForRedos(pattern, { maxPatternLength: 2000, budgetMs: 50 });
    if (analysis.vulnerable || analysis.aborted) {
      const pos = sf.getLineAndCharacterOfPosition(node.getStart(sf));
      issues.push({
        file: filePath,
        line: pos.line + 1,
        column: pos.character + 1,
        kind,
        pattern,
        reason: analysis.vulnerable
          ? (analysis.hazard ?? "vulnerable")
          : `aborted:${analysis.aborted}`,
        detail:
          analysis.detail ||
          analysis.saferAlternative ||
          `Pattern exceeded safe-regex analysis (${analysis.aborted})`,
      });
    }
  };

  const visit = (node: ts.Node) => {
    if (ts.isRegularExpressionLiteral(node)) {
      const text = node.text;
      const lastSlash = text.lastIndexOf("/");
      if (lastSlash > 0) {
        inspectPattern(text.slice(1, lastSlash), node, "literal");
      }
    } else if (
      (ts.isNewExpression(node) || ts.isCallExpression(node)) &&
      ts.isIdentifier(node.expression) &&
      node.expression.text === "RegExp" &&
      node.arguments &&
      node.arguments.length > 0
    ) {
      const arg0 = node.arguments[0]!;
      if (ts.isStringLiteral(arg0) || ts.isNoSubstitutionTemplateLiteral(arg0)) {
        inspectPattern(arg0.text, node, "RegExp");
      }
    }
    ts.forEachChild(node, visit);
  };

  visit(sf);
  return { patternsScanned, issues };
}

/**
 * Audits all deterministic security rule modules under `targets` for ReDoS hazards (#2925).
 */
export function auditRuleRegexes(
  rootDir: string = process.cwd(),
  targets: readonly string[] = DEFAULT_SCAN_TARGETS,
): RegexAuditSummary {
  const files = collectTargetFiles(targets, rootDir);
  let patternsScanned = 0;
  const issues: RegexAuditIssue[] = [];

  for (const absFile of files) {
    const relPath = path.relative(rootDir, absFile).replace(/\\/g, "/");
    const content = fs.readFileSync(absFile, "utf8");
    const res = auditSourceForUnsafeRegexes(relPath, content);
    patternsScanned += res.patternsScanned;
    issues.push(...res.issues);
  }

  return {
    filesScanned: files.length,
    patternsScanned,
    issues,
  };
}

const isMainModule =
  typeof process !== "undefined" &&
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMainModule) {
  const summary = auditRuleRegexes(process.cwd());
  if (summary.issues.length > 0) {
    console.error(
      `❌ Found ${summary.issues.length} potentially catastrophic regex(es) across ${summary.patternsScanned} pattern(s) in ${summary.filesScanned} file(s):\n`,
    );
    for (const issue of summary.issues) {
      console.error(
        `  • ${issue.file}:${issue.line}:${issue.column} [${issue.kind}] (${issue.reason}) ${issue.pattern}\n    ↳ ${issue.detail}`,
      );
    }
    process.exit(1);
  }

  console.log(
    `✅ Safe-regex audit passed: ${summary.patternsScanned} pattern(s) across ${summary.filesScanned} rule file(s) checked cleanly.`,
  );
}
