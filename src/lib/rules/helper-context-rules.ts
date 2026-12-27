import { computeDynamicFingerprint } from "@/lib/armor/fingerprint";
import { extractAddedLinesOnly } from "@/lib/armor/precheck";
import {
  isJsTsFilename,
  normalizeRepoFilePath,
  resolveHelperContextForFile,
  type HelperContextOptions,
  type ResolvedHelperDefinition,
} from "@/lib/armor/helper-context";
import { maskFindingText } from "@/lib/armor/secret-masking";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { createRuleDisableFilter } from "./disable-resolver";

export const HELPER_CONTEXT_RULE_IDS = {
  COMMAND_INJECTION: "SEC_HELPER_CMD_INJECTION",
  SQL_INJECTION: "SEC_HELPER_SQL_INJECTION",
  DOM_XSS: "SEC_HELPER_XSS",
  CODE_INJECTION: "SEC_HELPER_CODE_INJECTION",
} as const;

interface HelperSinkSpec {
  id: string;
  cwe: string;
  severity: "CRITICAL" | "HIGH";
  type: string;
  title: string;
  sinkRegex: RegExp;
  sanitizerRegex?: RegExp;
  remediation: string;
}

const HELPER_SINK_SPECS: readonly HelperSinkSpec[] = [
  {
    id: HELPER_CONTEXT_RULE_IDS.COMMAND_INJECTION,
    cwe: "CWE-78",
    severity: "CRITICAL",
    type: "Command Injection",
    title: "OS command execution sink inside called helper",
    sinkRegex:
      /\b(?:exec|execSync|spawnSync|spawn)\s*\(\s*(?:`[^`]*\$\{|[^)]*(?:\+|shell\s*:\s*true)|[A-Za-z_$][\w$]*\s*[,)])/,
    sanitizerRegex: /\b(?:execFile|execFileSync|escapeShellArg|ALLOWED_[A-Z0-9_]+)\b/,
    remediation:
      "Validate inputs against an allowlist and use execFile/spawn with shell: false and explicit argument arrays inside the helper.",
  },
  {
    id: HELPER_CONTEXT_RULE_IDS.SQL_INJECTION,
    cwe: "CWE-89",
    severity: "CRITICAL",
    type: "SQL Injection",
    title: "Dynamic SQL query sink inside called helper",
    sinkRegex:
      /\.(?:query|execute|\$queryRawUnsafe|\$executeRawUnsafe)\s*\(\s*(?:`[^`]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{|["'][^"']*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"']*["']\s*\+)/i,
    sanitizerRegex: /(?:\$queryRaw\b|\?\s*,|\$[1-9]\b)/,
    remediation:
      "Use parameterized queries ($1 / ?) or Prisma tagged template literals instead of string interpolation.",
  },
  {
    id: HELPER_CONTEXT_RULE_IDS.DOM_XSS,
    cwe: "CWE-79",
    severity: "HIGH",
    type: "XSS",
    title: "Unsanitized HTML rendering sink inside called helper",
    sinkRegex: /(?:\.innerHTML\s*=|dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:)/,
    sanitizerRegex: /\b(?:DOMPurify\.sanitize|sanitizeHtml|escapeHtml|xss)\b/,
    remediation:
      "Sanitize untrusted strings with DOMPurify.sanitize() or escapeHtml() before rendering as HTML.",
  },
  {
    id: HELPER_CONTEXT_RULE_IDS.CODE_INJECTION,
    cwe: "CWE-94",
    severity: "CRITICAL",
    type: "Code Injection",
    title: "Dynamic code evaluation sink (eval/Function) inside called helper",
    sinkRegex: /\b(?:eval|new\s+Function)\s*\(/,
    remediation: "Replace eval() / new Function() with JSON.parse() or a safe data parser.",
  },
];

const UNTRUSTED_INPUT_EXPR_RE =
  /\b(?:req\.(?:query|body|params|headers)|request\.(?:json|text|nextUrl)|searchParams\.get|process\.argv|userInput|rawInput|payload|input|untrusted)\b/;

const SAFE_CALLER_SANITIZER_RE =
  /\b(?:DOMPurify\.sanitize|sanitizeHtml|escapeHtml|validate[A-Z]\w+|parseInt|Number)\s*\(/;

function isStringOrNumberLiteralArg(argText: string): boolean {
  const trimmed = argText.trim();
  if (!trimmed) return true;
  if (
    /^(?:"[^"\\]*"|'[^'\\]*'|`[^`$\\]*`|\d+(?:\.\d+)?|true|false|null|undefined)$/.test(trimmed)
  ) {
    return true;
  }
  return false;
}

function collectTaintedLocalVars(file: FileChange): Set<string> {
  const vars = new Set<string>();
  const added = extractAddedLinesOnly(file.patch);
  for (const line of added) {
    const assignMatch = line.content.match(
      /\b(?:const|let|var)\s+(?:\{([^}]+)\}|([A-Za-z_$][\w$]*))\s*=\s*(.+)/,
    );
    if (!assignMatch) continue;
    const rhs = assignMatch[3] ?? "";
    const rhsTainted =
      UNTRUSTED_INPUT_EXPR_RE.test(rhs) ||
      Array.from(vars).some((v) => new RegExp(`\\b${v}\\b`).test(rhs));

    if (!rhsTainted) continue;

    if (assignMatch[2]) {
      vars.add(assignMatch[2]);
    } else if (assignMatch[1]) {
      for (const part of assignMatch[1].split(",")) {
        const clean = part.split(":").pop()?.trim();
        if (clean && /^[A-Za-z_$][\w$]*$/.test(clean)) vars.add(clean);
      }
    }
  }
  return vars;
}

function isCallArgUntrusted(argText: string, taintedVars: ReadonlySet<string>): boolean {
  if (!argText || isStringOrNumberLiteralArg(argText)) return false;
  if (SAFE_CALLER_SANITIZER_RE.test(argText)) return false;
  if (UNTRUSTED_INPUT_EXPR_RE.test(argText)) return true;
  for (const v of taintedVars) {
    if (new RegExp(`\\b${v}\\b`).test(argText)) return true;
  }
  return false;
}

function findMatchingHelperSinks(def: ResolvedHelperDefinition): HelperSinkSpec[] {
  const matches: HelperSinkSpec[] = [];
  const body = def.code;

  for (const spec of HELPER_SINK_SPECS) {
    if (!spec.sinkRegex.test(body)) continue;
    if (spec.sanitizerRegex && spec.sanitizerRegex.test(body)) continue;

    // Require at least one parameter of the helper (or a nested helper flow) to appear in the body
    if (def.params.length > 0) {
      const bodyAfterHeader = body.split(/\r?\n/).slice(1).join("\n");
      const usesParam = def.params.some((p) => new RegExp(`\\b${p}\\b`).test(bodyAfterHeader));
      if (!usesParam) continue;
    }

    matches.push(spec);
  }
  return matches;
}

export interface HelperContextRuleOptions extends HelperContextOptions {
  repositoryId?: string;
  enabled?: boolean;
  disabledRules?: readonly string[];
}

/**
 * Deterministic rule pass inspecting JS/TS helper functions called from changed lines (#3276).
 * Reports findings strictly on the changed callsite line while citing the resolved helper sink.
 */
export function runHelperContextSecurityRules(
  files: readonly FileChange[],
  options: HelperContextRuleOptions = {},
): ScanFinding[] {
  const disableFilter = createRuleDisableFilter(options, "helperContext");
  if (disableFilter.familyDisabled) return [];

  const repositoryId = options.repositoryId || "default-repo";
  const findings: ScanFinding[] = [];
  const seenKeys = new Set<string>();

  for (const file of files) {
    if (!file.patch || !isJsTsFilename(file.filename)) continue;

    const normalizedFilename = normalizeRepoFilePath(file.filename);
    const added = extractAddedLinesOnly(file.patch);
    if (added.length === 0) continue;

    const changedLineMap = new Map<number, string>(added.map((l) => [l.number, l.content]));
    const taintedVars = collectTaintedLocalVars(file);
    const context = resolveHelperContextForFile(file, files, options);
    if (context.definitions.length === 0) continue;

    // Map intermediate depth calls back to depth-1 changed callsites
    const defByLocation = new Map<string, ResolvedHelperDefinition>(
      context.definitions.map((d) => [`${d.filename}::${d.symbolName}`, d]),
    );

    const traceRootChangedCalls = (
      def: ResolvedHelperDefinition,
      visited = new Set<string>(),
    ): Array<{ line: number; code: string; argText: string; chain: string[] }> => {
      const key = `${def.filename}::${def.symbolName}`;
      if (visited.has(key)) return [];
      visited.add(key);

      const roots: Array<{ line: number; code: string; argText: string; chain: string[] }> = [];
      for (const site of def.calledFrom) {
        if (site.callerFile === normalizedFilename && changedLineMap.has(site.callerLine)) {
          roots.push({
            line: site.callerLine,
            code: site.callerCode,
            argText: site.argText,
            chain: [def.symbolName],
          });
        } else {
          // Trace caller helper in definitions
          for (const candidate of context.definitions) {
            if (
              candidate.filename === site.callerFile &&
              site.callerLine >= candidate.startLine &&
              site.callerLine <= candidate.endLine &&
              defByLocation.has(`${candidate.filename}::${candidate.symbolName}`)
            ) {
              for (const parentRoot of traceRootChangedCalls(candidate, visited)) {
                roots.push({
                  ...parentRoot,
                  chain: [...parentRoot.chain, def.symbolName],
                });
              }
            }
          }
        }
      }
      return roots;
    };

    for (const def of context.definitions) {
      const matchingSpecs = findMatchingHelperSinks(def);
      if (matchingSpecs.length === 0) continue;

      const rootCalls = traceRootChangedCalls(def);
      for (const root of rootCalls) {
        if (!isCallArgUntrusted(root.argText, taintedVars)) continue;

        for (const spec of matchingSpecs) {
          if (disableFilter.isRuleDisabled(spec.id)) continue;

          const dedupKey = `${file.filename}:${root.line}:${spec.id}`;
          if (seenKeys.has(dedupKey)) continue;
          seenKeys.add(dedupKey);

          const snippet = maskFindingText(root.code.trim());
          const fp = computeDynamicFingerprint(repositoryId, file.filename, spec.id, snippet);
          const chainStr = root.chain.join(" -> ");

          findings.push({
            type: spec.type,
            severity: spec.severity,
            cwe: spec.cwe,
            description: maskFindingText(
              `[${spec.id}] ${spec.title} via helper ${chainStr}() (${def.filename}:${def.startLine}-${def.endLine}) triggered from changed line.`,
            ),
            fileLocation: file.filename,
            lineStart: root.line,
            lineEnd: root.line,
            codeSnippet: snippet,
            remediation: spec.remediation,
            dynamicFingerprint: fp.fingerprint,
            matchedSignatures: [spec.id],
            language:
              file.filename.endsWith(".ts") || file.filename.endsWith(".tsx")
                ? "typescript"
                : "javascript",
            confidence: "HIGH",
            confidenceReason: `Untrusted input passed into helper ${chainStr}() containing a ${spec.type} sink.`,
          });
        }
      }
    }
  }

  return findings;
}
