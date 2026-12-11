/**
 * Deterministic ReDoS (Regular Expression Denial of Service) Detection Rule (#2132)
 *
 * Extracts regex literals (`/.../flags`) and `RegExp(...)` arguments from JS/TS,
 * as well as `re.compile(...)` / `re.<fn>(...)` patterns from Python in added lines,
 * and runs a bounded-time, bounded-length static check for CWE-1333 backtracking hazards:
 * - Nested quantifiers without a mandatory disjoint separator (e.g. `(a+)+`, `(\w*)*`, `(a+\s*)+`)
 * - Overlapping alternations under repetition (e.g. `(a|ab)+`, `([a-z]|[a-z0-9])+`)
 * - Adjacent overlapping unbounded repetitions (e.g. `.*.*`, `\d+\d+`, `[a-z]+[a-z]+`)
 *
 * Aborts safely if a pattern exceeds length/node/time budgets or has malformed syntax.
 */

import { parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import type { Severity } from "@/lib/severity";

export const REDOS_RULE_IDS = {
  REDOS: "SEC_REDOS",
} as const;

export type RedosRuleId = (typeof REDOS_RULE_IDS)[keyof typeof REDOS_RULE_IDS];

export type RedosHazardKind =
  "nested_quantifier" | "overlapping_alternation" | "overlapping_repetition";

export interface RegexAnalysisResult {
  vulnerable: boolean;
  hazard?: RedosHazardKind;
  detail?: string;
  saferAlternative?: string;
  aborted?: "too_long" | "malformed" | "timeout";
}

export interface RedosRuleFinding {
  ruleId: RedosRuleId;
  cwe: "CWE-1333";
  severity: Severity;
  type: "Vulnerability";
  fileLocation: string;
  lineStart: number;
  lineEnd: number;
  pattern: string;
  hazard: RedosHazardKind;
  snippet: string;
  description: string;
  oneLineFix: string;
  remediation: string;
}

export interface RedosRuleOptions {
  enabled?: boolean;
  disabledRules?: string[];
  repositoryId?: string;
  maxPatternLength?: number;
  budgetMs?: number;
}

export const DEFAULT_MAX_REGEX_LENGTH = 500;
export const DEFAULT_ANALYSIS_BUDGET_MS = 10;
const MAX_AST_NODES = 1000;

interface AnalyzedLine {
  number: number;
  content: string;
  kind?: "added" | "context";
}

interface ExtractedRegex {
  pattern: string;
  flags: string;
  sourceKind: "literal" | "RegExp" | "python_re";
}

// ============================================================================
// Bounded Regex AST & Static Analyzer
// ============================================================================

type QuantifierInfo = {
  unbounded: boolean;
  nullable: boolean;
  possessive: boolean;
};

type CharSummary =
  | { kind: "any" }
  | { kind: "empty" }
  | { kind: "chars"; chars: Set<string>; negated: boolean; classes: Set<string> };

type AstNode =
  | { type: "char"; char: string; classTag?: string }
  | { type: "any" }
  | { type: "charClass"; chars: Set<string>; negated: boolean; classes: Set<string> }
  | {
      type: "group";
      atomic: boolean;
      branches: AstNode[][];
    }
  | {
      type: "quantified";
      child: AstNode;
      quant: QuantifierInfo;
    }
  | { type: "anchor" };

class BudgetAbortError extends Error {
  readonly reason: "malformed" | "timeout";
  constructor(reason: "malformed" | "timeout") {
    super(reason);
    this.reason = reason;
  }
}

class BoundedRegexParser {
  private pos = 0;
  private nodes = 0;
  private readonly deadline: number;

  constructor(
    private readonly pattern: string,
    budgetMs: number,
  ) {
    this.deadline = Date.now() + budgetMs;
  }

  private tick() {
    this.nodes++;
    if (this.nodes > MAX_AST_NODES || (this.nodes % 64 === 0 && Date.now() > this.deadline)) {
      throw new BudgetAbortError("timeout");
    }
  }

  parse(): AstNode[][] {
    const branches = this.parseAlternation(false);
    if (this.pos < this.pattern.length) {
      throw new BudgetAbortError("malformed");
    }
    return branches;
  }

  private parseAlternation(inGroup: boolean): AstNode[][] {
    const branches: AstNode[][] = [[]];
    while (this.pos < this.pattern.length) {
      this.tick();
      const ch = this.pattern[this.pos];
      if (ch === ")" && inGroup) {
        this.pos++;
        return branches;
      }
      if (ch === ")") {
        throw new BudgetAbortError("malformed");
      }
      if (ch === "|") {
        this.pos++;
        branches.push([]);
        continue;
      }
      const atom = this.parseAtom();
      if (!atom) continue;
      const quantified = this.maybeWrapQuantifier(atom);
      branches[branches.length - 1].push(quantified);
    }
    if (inGroup) {
      throw new BudgetAbortError("malformed");
    }
    return branches;
  }

  private parseAtom(): AstNode | null {
    const ch = this.pattern[this.pos];
    if (ch === "^" || ch === "$") {
      this.pos++;
      return { type: "anchor" };
    }
    if (ch === ".") {
      this.pos++;
      return { type: "any" };
    }
    if (ch === "[") {
      return this.parseCharClass();
    }
    if (ch === "(") {
      return this.parseGroup();
    }
    if (ch === "*" || ch === "+" || ch === "?" || ch === "{") {
      // Unexpected leading quantifier without atom (literal `{` handled carefully)
      if (ch === "{" && !/^\{\d+(?:,\d*)?\}/.test(this.pattern.slice(this.pos))) {
        this.pos++;
        return { type: "char", char: "{" };
      }
      throw new BudgetAbortError("malformed");
    }
    if (ch === "\\") {
      return this.parseEscape();
    }
    this.pos++;
    return { type: "char", char: ch };
  }

  private parseEscape(): AstNode {
    this.pos++; // skip '\'
    if (this.pos >= this.pattern.length) {
      throw new BudgetAbortError("malformed");
    }
    const esc = this.pattern[this.pos++];
    if (esc === "b" || esc === "B") {
      return { type: "anchor" };
    }
    if (esc === "d" || esc === "D" || esc === "w" || esc === "W" || esc === "s" || esc === "S") {
      return { type: "char", char: `\\${esc}`, classTag: esc };
    }
    // Skip \xHH, \uHHHH, \u{...}, \p{...}
    if (esc === "x" && /^[0-9a-fA-F]{2}/.test(this.pattern.slice(this.pos))) {
      this.pos += 2;
    } else if (esc === "u") {
      if (this.pattern[this.pos] === "{") {
        const end = this.pattern.indexOf("}", this.pos);
        if (end === -1) throw new BudgetAbortError("malformed");
        this.pos = end + 1;
      } else if (/^[0-9a-fA-F]{4}/.test(this.pattern.slice(this.pos))) {
        this.pos += 4;
      }
    } else if ((esc === "p" || esc === "P") && this.pattern[this.pos] === "{") {
      const end = this.pattern.indexOf("}", this.pos);
      if (end === -1) throw new BudgetAbortError("malformed");
      this.pos = end + 1;
      return { type: "char", char: `\\${esc}{}`, classTag: esc };
    }
    return { type: "char", char: esc };
  }

  private parseCharClass(): AstNode {
    this.pos++; // skip '['
    let negated = false;
    if (this.pattern[this.pos] === "^") {
      negated = true;
      this.pos++;
    }
    const chars = new Set<string>();
    const classes = new Set<string>();
    let first = true;
    while (this.pos < this.pattern.length) {
      this.tick();
      const ch = this.pattern[this.pos];
      if (ch === "]" && !first) {
        this.pos++;
        return { type: "charClass", chars, negated, classes };
      }
      first = false;
      if (ch === "\\") {
        this.pos++;
        if (this.pos >= this.pattern.length) throw new BudgetAbortError("malformed");
        const esc = this.pattern[this.pos++];
        if ("dDwWsS".includes(esc)) classes.add(esc);
        else chars.add(esc);
        continue;
      }
      // Range a-z
      if (
        this.pos + 2 < this.pattern.length &&
        this.pattern[this.pos + 1] === "-" &&
        this.pattern[this.pos + 2] !== "]"
      ) {
        const startCode = ch.charCodeAt(0);
        const endCode = this.pattern[this.pos + 2].charCodeAt(0);
        if (endCode < startCode) {
          throw new BudgetAbortError("malformed");
        }
        const limit = Math.min(endCode, startCode + 128);
        for (let c = startCode; c <= limit; c++) {
          chars.add(String.fromCharCode(c));
        }
        this.pos += 3;
        continue;
      }
      chars.add(ch);
      this.pos++;
    }
    throw new BudgetAbortError("malformed");
  }

  private parseGroup(): AstNode {
    this.pos++; // skip '('
    let atomic = false;
    if (this.pattern[this.pos] === "?") {
      const rest = this.pattern.slice(this.pos + 1);
      if (rest.startsWith(">")) {
        atomic = true;
        this.pos += 2;
      } else if (rest.startsWith(":")) {
        this.pos += 2;
      } else if (rest.startsWith("=") || rest.startsWith("!")) {
        atomic = true; // lookahead acts as assertion boundary
        this.pos += 2;
      } else if (rest.startsWith("<=") || rest.startsWith("<!")) {
        atomic = true;
        this.pos += 3;
      } else if (rest.startsWith("<")) {
        const closeAngle = this.pattern.indexOf(">", this.pos + 2);
        if (closeAngle === -1) throw new BudgetAbortError("malformed");
        this.pos = closeAngle + 1;
      } else if (rest.startsWith("P<")) {
        const closeAngle = this.pattern.indexOf(">", this.pos + 3);
        if (closeAngle === -1) throw new BudgetAbortError("malformed");
        this.pos = closeAngle + 1;
      } else if (/^[imsuxaL]+(?::|\))/.test(rest)) {
        const flagMatch = /^[imsuxaL]+(:|\))/.exec(rest)!;
        if (flagMatch[1] === ")") {
          this.pos += 1 + flagMatch[0].length;
          return { type: "anchor" };
        }
        this.pos += 1 + flagMatch[0].length;
      }
    }
    const branches = this.parseAlternation(true);
    return { type: "group", atomic, branches };
  }

  private maybeWrapQuantifier(atom: AstNode): AstNode {
    if (this.pos >= this.pattern.length) return atom;
    const ch = this.pattern[this.pos];
    let quant: QuantifierInfo | null = null;

    if (ch === "*") {
      this.pos++;
      quant = { unbounded: true, nullable: true, possessive: false };
    } else if (ch === "+") {
      this.pos++;
      quant = { unbounded: true, nullable: false, possessive: false };
    } else if (ch === "?") {
      this.pos++;
      quant = { unbounded: false, nullable: true, possessive: false };
    } else if (ch === "{") {
      const m = /^\{(\d+)(?:,(\d*))?\}/.exec(this.pattern.slice(this.pos));
      if (m) {
        this.pos += m[0].length;
        const min = Number(m[1]);
        const hasComma = m[2] !== undefined;
        const max = m[2] === "" ? Infinity : hasComma ? Number(m[2]) : min;
        if (max < min) throw new BudgetAbortError("malformed");
        quant = {
          unbounded: max === Infinity || max - min >= 15,
          nullable: min === 0,
          possessive: false,
        };
      }
    }

    if (!quant) return atom;

    // Lazy (?) or possessive (+) modifier
    if (this.pos < this.pattern.length) {
      const mod = this.pattern[this.pos];
      if (mod === "?") {
        this.pos++;
      } else if (mod === "+") {
        quant.possessive = true;
        this.pos++;
      }
    }

    return { type: "quantified", child: atom, quant };
  }
}

function summarizeNode(node: AstNode): CharSummary {
  switch (node.type) {
    case "any":
      return { kind: "any" };
    case "anchor":
      return { kind: "empty" };
    case "char":
      if (node.classTag) {
        return {
          kind: "chars",
          chars: new Set(),
          negated: false,
          classes: new Set([node.classTag]),
        };
      }
      return { kind: "chars", chars: new Set([node.char]), negated: false, classes: new Set() };
    case "charClass":
      return { kind: "chars", chars: node.chars, negated: node.negated, classes: node.classes };
    case "quantified":
      return summarizeNode(node.child);
    case "group": {
      if (node.branches.length === 0) return { kind: "empty" };
      const branchFirsts: CharSummary[] = [];
      for (const branch of node.branches) {
        const firstNonEmpty = branch.find((n) => summarizeNode(n).kind !== "empty");
        if (firstNonEmpty) branchFirsts.push(summarizeNode(firstNonEmpty));
      }
      if (branchFirsts.length === 0) return { kind: "empty" };
      return mergeSummaries(branchFirsts);
    }
  }
}

function summarizeTrailingNode(node: AstNode): CharSummary {
  if (node.type === "quantified") {
    return summarizeTrailingNode(node.child);
  }
  if (node.type === "group") {
    if (node.branches.length === 0) return { kind: "empty" };
    const trailing: CharSummary[] = [];
    for (const branch of node.branches) {
      for (let idx = branch.length - 1; idx >= 0; idx--) {
        const part = branch[idx];
        const s = summarizeTrailingNode(part);
        if (s.kind === "empty") continue;
        trailing.push(s);
        if (isAlwaysNonNullable(part)) break;
      }
    }
    if (trailing.length === 0) return { kind: "empty" };
    return mergeSummaries(trailing);
  }
  return summarizeNode(node);
}

function mergeSummaries(items: CharSummary[]): CharSummary {
  const chars = new Set<string>();
  const classes = new Set<string>();
  for (const s of items) {
    if (s.kind === "any") return { kind: "any" };
    if (s.kind === "chars") {
      if (s.negated) return { kind: "any" };
      for (const c of s.chars) chars.add(c);
      for (const cl of s.classes) classes.add(cl);
    }
  }
  return { kind: "chars", chars, negated: false, classes };
}

function summariesOverlap(a: CharSummary, b: CharSummary): boolean {
  if (a.kind === "empty" || b.kind === "empty") return false;
  if (a.kind === "any" || b.kind === "any") return true;
  if (a.negated || b.negated) return true;

  for (const cl of a.classes) {
    if (b.classes.has(cl)) return true;
    if (cl === "w" && (b.classes.has("d") || [...b.chars].some((c) => /\w/.test(c)))) return true;
    if (cl === "d" && (b.classes.has("w") || [...b.chars].some((c) => /\d/.test(c)))) return true;
    if (cl === "s" && [...b.chars].some((c) => /\s/.test(c))) return true;
  }
  for (const cl of b.classes) {
    if (cl === "w" && (a.classes.has("d") || [...a.chars].some((c) => /\w/.test(c)))) return true;
    if (cl === "d" && (a.classes.has("w") || [...a.chars].some((c) => /\d/.test(c)))) return true;
    if (cl === "s" && [...a.chars].some((c) => /\s/.test(c))) return true;
  }
  for (const c of a.chars) {
    if (b.chars.has(c)) return true;
  }
  return false;
}

function isAlwaysNonNullable(node: AstNode): boolean {
  if (node.type === "anchor") return false;
  if (node.type === "quantified") return !node.quant.nullable && isAlwaysNonNullable(node.child);
  if (node.type === "group") {
    return node.branches.every((b) => b.some(isAlwaysNonNullable));
  }
  return true;
}

function hasUnboundedQuantifierInside(node: AstNode): boolean {
  if (node.type === "quantified") {
    if (node.quant.unbounded && !node.quant.possessive) return true;
    return hasUnboundedQuantifierInside(node.child);
  }
  if (node.type === "group") {
    if (node.atomic) return false;
    return node.branches.some((branch) => branch.some(hasUnboundedQuantifierInside));
  }
  return false;
}

/**
 * Checks whether an outer quantified group `(X)` has a mandatory disjoint literal/class
 * separating every inner quantified repetition from the next outer iteration (e.g. `([a-z]+\.)+`).
 */
function hasDisjointMandatorySeparator(branches: AstNode[][]): boolean {
  if (branches.length !== 1) return false;
  const seq = branches[0];
  if (seq.length < 2) return false;

  const last = seq[seq.length - 1];
  const prev = seq[seq.length - 2];
  if (!isAlwaysNonNullable(last)) return false;

  const lastSum = summarizeNode(last);
  if (lastSum.kind === "any" || lastSum.kind === "empty") return false;
  const prevSum = summarizeNode(prev);
  return !summariesOverlap(prevSum, lastSum);
}

function inspectBranchesForHazards(
  branches: AstNode[][],
): { hazard: RedosHazardKind; detail: string; saferAlternative: string } | null {
  for (const branch of branches) {
    // 1. Check adjacent overlapping unbounded repetitions at the same sequence level (e.g. `.*.*`, `\d+\d+`)
    for (let i = 0; i < branch.length - 1; i++) {
      const left = branch[i];
      const right = branch[i + 1];
      if (
        left.type === "quantified" &&
        right.type === "quantified" &&
        left.quant.unbounded &&
        right.quant.unbounded &&
        !left.quant.possessive &&
        !right.quant.possessive
      ) {
        const leftSummary = summarizeTrailingNode(left.child);
        const rightSummary = summarizeNode(right.child);
        if (summariesOverlap(leftSummary, rightSummary)) {
          return {
            hazard: "overlapping_repetition",
            detail:
              "adjacent unbounded overlapping repetitions can trigger polynomial backtracking",
            saferAlternative:
              "Collapse adjacent unbounded quantifiers into a single quantified expression or restrict length.",
          };
        }
      }
    }

    // 2. Inspect each quantified group or nested structure
    for (const node of branch) {
      if (node.type === "quantified" && node.quant.unbounded && !node.quant.possessive) {
        const child = node.child;
        if (child.type === "group" && !child.atomic) {
          // 2a. Nested unbounded quantifier inside quantified group
          const innerNested = child.branches.some((sub) => sub.some(hasUnboundedQuantifierInside));
          if (innerNested && !hasDisjointMandatorySeparator(child.branches)) {
            return {
              hazard: "nested_quantifier",
              detail:
                "nested unbounded quantifier inside a repeated group can cause exponential backtracking",
              saferAlternative:
                "Flatten nested quantifiers, use mutually exclusive character classes, apply atomic grouping, or bound input length / use RE2.",
            };
          }

          // 2b. Overlapping alternation inside repeated group `(A|B)+`
          if (child.branches.length >= 2) {
            const branchSummaries = child.branches.map((sub) => {
              const nonNull = sub.find(isAlwaysNonNullable) ?? sub[0];
              return nonNull ? summarizeNode(nonNull) : ({ kind: "empty" } as CharSummary);
            });
            for (let a = 0; a < branchSummaries.length; a++) {
              for (let b = a + 1; b < branchSummaries.length; b++) {
                if (summariesOverlap(branchSummaries[a], branchSummaries[b])) {
                  return {
                    hazard: "overlapping_alternation",
                    detail:
                      "overlapping alternation branches inside a repeated group allow exponential ambiguity",
                    saferAlternative:
                      "Refactor alternation branches to have disjoint prefixes or switch to a linear-time engine (e.g. google-re2).",
                  };
                }
              }
            }
          }

          // Recurse into inner group branches
          const subHazard = inspectBranchesForHazards(child.branches);
          if (subHazard) return subHazard;
        }
      } else if (node.type === "group" && !node.atomic) {
        const subHazard = inspectBranchesForHazards(node.branches);
        if (subHazard) return subHazard;
      }
    }
  }

  return null;
}

/**
 * Analyzes a regex pattern string for catastrophic backtracking (ReDoS) hazards
 * within strict length and time budgets (#2132).
 */
export function analyzeRegexForRedos(
  pattern: string,
  options: { maxPatternLength?: number; budgetMs?: number } = {},
): RegexAnalysisResult {
  const maxLen = options.maxPatternLength ?? DEFAULT_MAX_REGEX_LENGTH;
  const budgetMs = options.budgetMs ?? DEFAULT_ANALYSIS_BUDGET_MS;

  if (!pattern || pattern.length === 0) {
    return { vulnerable: false };
  }
  if (pattern.length > maxLen) {
    return { vulnerable: false, aborted: "too_long" };
  }

  try {
    const parser = new BoundedRegexParser(pattern, budgetMs);
    const branches = parser.parse();
    const hazardInfo = inspectBranchesForHazards(branches);
    if (!hazardInfo) {
      return { vulnerable: false };
    }
    return {
      vulnerable: true,
      hazard: hazardInfo.hazard,
      detail: hazardInfo.detail,
      saferAlternative: hazardInfo.saferAlternative,
    };
  } catch (err) {
    if (err instanceof BudgetAbortError) {
      return { vulnerable: false, aborted: err.reason };
    }
    return { vulnerable: false, aborted: "malformed" };
  }
}

// ============================================================================
// Regex Extraction from JS/TS and Python Source Lines
// ============================================================================

function unescapeStringPattern(raw: string, isPythonRaw: boolean): string {
  if (isPythonRaw) return raw;
  // Turn double backslashes in normal string literals into single regex backslashes
  return raw.replace(/\\\\/g, "\\");
}

function readQuotedString(
  line: string,
  quoteIdx: number,
): { value: string; endIdx: number } | null {
  const quote = line[quoteIdx];
  if (quote !== '"' && quote !== "'") return null;
  let value = "";
  let i = quoteIdx + 1;
  while (i < line.length) {
    const ch = line[i];
    if (ch === "\\" && i + 1 < line.length) {
      value += ch + line[i + 1];
      i += 2;
      continue;
    }
    if (ch === quote) {
      return { value, endIdx: i };
    }
    value += ch;
    i++;
  }
  return null;
}

const REGEX_LITERAL_PREFIX_TOKENS = new Set([
  "=",
  "(",
  "[",
  ",",
  ":",
  "?",
  "!",
  "&",
  "|",
  ";",
  "{",
  ">",
]);

function canPrecedeRegexLiteral(before: string): boolean {
  const trimmed = before.trimEnd();
  if (!trimmed) return true;
  const last = trimmed[trimmed.length - 1];
  if (REGEX_LITERAL_PREFIX_TOKENS.has(last)) return true;
  return /\b(?:return|throw|case|typeof|yield|await|in|of|else)$/.test(trimmed);
}

function extractRegexesFromJsLine(line: string): ExtractedRegex[] {
  const results: ExtractedRegex[] = [];

  // 1. Extract `new RegExp("...", ...)` and `RegExp("...", ...)`
  const regExpCtor = /\b(?:new\s+)?RegExp\s*\(\s*(['"])/g;
  let ctorMatch: RegExpExecArray | null;
  while ((ctorMatch = regExpCtor.exec(line)) !== null) {
    const quoteIdx = ctorMatch.index + ctorMatch[0].length - 1;
    const str = readQuotedString(line, quoteIdx);
    if (str && str.value.trim()) {
      results.push({
        pattern: unescapeStringPattern(str.value, false),
        flags: "",
        sourceKind: "RegExp",
      });
    }
  }

  // 2. Scan for JS regex literals `/pattern/flags` while respecting strings and comments
  let i = 0;
  let inString: string | null = null;
  while (i < line.length) {
    const ch = line[i];
    if (inString) {
      if (ch === "\\" && i + 1 < line.length) {
        i += 2;
        continue;
      }
      if (ch === inString) inString = null;
      i++;
      continue;
    }

    if (ch === '"' || ch === "'" || ch === "`") {
      inString = ch;
      i++;
      continue;
    }

    // Line comment starts: stop scanning
    if (ch === "/" && line[i + 1] === "/") {
      break;
    }
    // Block comment
    if (ch === "/" && line[i + 1] === "*") {
      const close = line.indexOf("*/", i + 2);
      if (close === -1) break;
      i = close + 2;
      continue;
    }

    if (ch === "/" && line[i + 1] !== "/" && canPrecedeRegexLiteral(line.slice(0, i))) {
      // Read until unescaped `/` outside `[...]`
      let j = i + 1;
      let inClass = false;
      let pattern = "";
      let closed = false;
      while (j < line.length) {
        const rc = line[j];
        if (rc === "\\" && j + 1 < line.length) {
          pattern += rc + line[j + 1];
          j += 2;
          continue;
        }
        if (rc === "[" && !inClass) {
          inClass = true;
          pattern += rc;
          j++;
          continue;
        }
        if (rc === "]" && inClass) {
          inClass = false;
          pattern += rc;
          j++;
          continue;
        }
        if (rc === "/" && !inClass) {
          closed = true;
          break;
        }
        pattern += rc;
        j++;
      }

      if (closed && pattern.length > 0) {
        let fIdx = j + 1;
        let flags = "";
        while (fIdx < line.length && /[dgimsuvy]/.test(line[fIdx])) {
          flags += line[fIdx];
          fIdx++;
        }
        const afterFlags = line[fIdx] ?? "";
        if (!afterFlags || /[\s,;.)\]}?:]/.test(afterFlags)) {
          results.push({ pattern, flags, sourceKind: "literal" });
          i = fIdx;
          continue;
        }
      }
    }
    i++;
  }

  return results;
}

function extractRegexesFromPythonLine(line: string): ExtractedRegex[] {
  const results: ExtractedRegex[] = [];
  const pyRegexCall =
    /\b(?:re|regex)\s*\.\s*(?:compile|match|search|fullmatch|findall|finditer|sub|split)\s*\(\s*([rRbBuU]?)(['"])/g;
  let match: RegExpExecArray | null;
  while ((match = pyRegexCall.exec(line)) !== null) {
    const prefix = match[1].toLowerCase();
    const isRaw = prefix.includes("r");
    const quoteIdx = match.index + match[0].length - 1;
    // Skip triple-quoted here to keep single-line parsing deterministic
    if (line.slice(quoteIdx, quoteIdx + 3) === match[2].repeat(3)) {
      continue;
    }
    const str = readQuotedString(line, quoteIdx);
    if (str && str.value.trim()) {
      results.push({
        pattern: unescapeStringPattern(str.value, isRaw),
        flags: "",
        sourceKind: "python_re",
      });
    }
  }
  return results;
}

// ============================================================================
// Public Rule Functions
// ============================================================================

function isJsLikeFile(filename: string): boolean {
  return /\.(?:[cm]?[jt]sx?)$/i.test(filename);
}

function isPythonFile(filename: string): boolean {
  return /\.pyw?$/i.test(filename);
}

function isCommentLine(line: string, isPython: boolean): boolean {
  const trimmed = line.trim();
  if (!trimmed) return true;
  if (isPython) return trimmed.startsWith("#");
  return trimmed.startsWith("//") || trimmed.startsWith("/*") || trimmed.startsWith("*");
}

function extractLines(sourceOrPatch: string): AnalyzedLine[] {
  const isDiff =
    sourceOrPatch.includes("@@ ") &&
    (sourceOrPatch.includes("\n+") ||
      sourceOrPatch.startsWith("+") ||
      sourceOrPatch.includes("--- "));
  if (isDiff) {
    return parseUnifiedPatch(sourceOrPatch).lines;
  }
  return sourceOrPatch.split(/\r?\n/).map((content, idx) => ({
    number: idx + 1,
    content,
    kind: "added",
  }));
}

/**
 * Scans added lines or source text for ReDoS-vulnerable regular expressions (#2132).
 */
export function scanSourceForRedos(
  sourceOrPatch: string,
  filename: string,
  options: Pick<RedosRuleOptions, "maxPatternLength" | "budgetMs"> = {},
): RedosRuleFinding[] {
  const isPython = isPythonFile(filename);
  const isJsOrTs = isJsLikeFile(filename);
  if (!sourceOrPatch || (!isPython && !isJsOrTs)) return [];

  const lines = extractLines(sourceOrPatch);
  const findings: RedosRuleFinding[] = [];
  const emitted = new Set<string>();

  for (const item of lines) {
    if (item.kind && item.kind !== "added") continue;
    if (isCommentLine(item.content, isPython)) continue;

    const extracted = isPython
      ? extractRegexesFromPythonLine(item.content)
      : extractRegexesFromJsLine(item.content);

    for (const entry of extracted) {
      const analysis = analyzeRegexForRedos(entry.pattern, options);
      if (!analysis.vulnerable || !analysis.hazard) continue;

      const dedupKey = `${item.number}:${entry.pattern}`;
      if (emitted.has(dedupKey)) continue;
      emitted.add(dedupKey);

      findings.push({
        ruleId: REDOS_RULE_IDS.REDOS,
        cwe: "CWE-1333",
        severity: "HIGH",
        type: "Vulnerability",
        fileLocation: filename,
        lineStart: item.number,
        lineEnd: item.number,
        pattern: entry.pattern,
        hazard: analysis.hazard,
        snippet: item.content.trim(),
        description: `Potential ReDoS vulnerability (${analysis.hazard}) at line ${item.number} for pattern /${entry.pattern}/: ${analysis.detail}.`,
        oneLineFix:
          analysis.saferAlternative ||
          "Rewrite the regex without ambiguous nested repetition, enforce an input length limit, or use a linear-time engine such as RE2.",
        remediation:
          "Avoid nested unbounded quantifiers and overlapping repeated alternations on untrusted input. Enforce strict input length bounds before matching or evaluate untrusted input with a linear-time regex engine (e.g. node-re2 / google-re2).",
      });
    }
  }

  return findings;
}

/**
 * Scans a single FileChange for ReDoS vulnerabilities.
 */
export function scanFileWithRedosRules(
  file: FileChange,
  options: RedosRuleOptions = {},
): ScanFinding[] {
  if (options.enabled === false) return [];

  const disabledSet = new Set(options.disabledRules ?? []);
  if (
    disabledSet.has(REDOS_RULE_IDS.REDOS) ||
    disabledSet.has("redos") ||
    disabledSet.has("redosRules")
  ) {
    return [];
  }

  const raw = file.patch || file.content;
  if (!raw || !raw.trim()) return [];

  const rawFindings = scanSourceForRedos(raw, file.filename, options);
  const repositoryId = options.repositoryId || "default-repo";

  return rawFindings.map((finding) => {
    const standardFp = computeFingerprint(
      repositoryId,
      file.filename,
      finding.type,
      finding.snippet,
    );
    const dynFp = computeDynamicFingerprint(
      repositoryId,
      file.filename,
      finding.type,
      finding.snippet,
    );

    return {
      type: finding.type,
      severity: finding.severity,
      confidence: "HIGH",
      confidenceReason: `Deterministic ReDoS static rule: ${finding.ruleId}`,
      description: `[${finding.ruleId}] (${finding.cwe}) ${finding.description} Fix: ${finding.oneLineFix}`,
      fileLocation: file.filename,
      lineStart: finding.lineStart,
      lineEnd: finding.lineEnd,
      codeSnippet: finding.snippet,
      remediation: finding.remediation,
      matchedSignatures: [finding.ruleId],
      cwe: finding.cwe,
      fingerprint: standardFp,
      dynamicFingerprint: dynFp.fingerprint,
    };
  });
}

/**
 * Runs deterministic ReDoS detection across all changed files (#2132).
 */
export function runRedosSecurityRules(
  files: FileChange[],
  options: RedosRuleOptions = {},
): ScanFinding[] {
  if (options.enabled === false) return [];

  const disabledSet = new Set(options.disabledRules ?? []);
  if (
    disabledSet.has(REDOS_RULE_IDS.REDOS) ||
    disabledSet.has("redos") ||
    disabledSet.has("redosRules")
  ) {
    return [];
  }

  const findings: ScanFinding[] = [];
  for (const file of files) {
    findings.push(...scanFileWithRedosRules(file, options));
  }
  return findings;
}

import { analyzeRedosHardening } from "./redos-hardening";
export { analyzeRedosHardening } from "./redos-hardening";

export function runRedosHardeningRules(
  files: FileChange[],
  repositoryId?: string,
): ScanFinding[] {
  return analyzeRedosHardening(files, repositoryId);
}
