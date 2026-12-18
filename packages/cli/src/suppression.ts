/**
 * Inline Comment Suppression Directive Engine for SecureFlow CLI (#2051, #2923)
 *
 * Allows developers to suppress known false positives or intentional test fixtures
 * directly in source code using inline comment directives.
 *
 * Supported syntaxes (same line or immediately preceding line):
 *   // secureflow-ignore: <reason>
 *   # secureflow-ignore: <reason>
 *   /* secureflow-ignore: <reason> * /
 *   // secureflow-ignore RULE_ID reason="..." until=YYYY-MM-DD
 *   # secureflow-ignore RULE_ID reason="..." until=YYYY-MM-DD
 *   // secureflow-ignore[expires=YYYY-MM-DD,rule=RULE_ID]: <reason>
 *   // secureflow-ignore-next-line RULE_ID reason="..." until=YYYY-MM-DD
 */

import type { Violation } from "./scanner.js";

export interface InlineDirective {
  /** 1-based line number where the directive comment resides */
  line: number;
  /** Extracted justification reason */
  reason: string;
  /** Whether a non-empty justification reason was supplied */
  hasReason: boolean;
  /** Raw expiration string (e.g. "2026-12-31") if present */
  rawExpiry?: string | undefined;
  /** Parsed UTC Date for expiration, or null if unparseable */
  expiresDate?: Date | undefined;
  /** Specific rule target (e.g. "SECUREFLOW-001") if specified */
  rule?: string | undefined;
  /** Specific rule targets when multiple comma-separated IDs are supplied */
  rules?: string[] | undefined;
  /** Whether directive explicitly used `-next-line` (applies only to line + 1) */
  isNextLine?: boolean | undefined;
  /** True if directive has an invalid format or expired date */
  isValid: boolean;
  /** If invalid, explanation of why directive was rejected */
  rejectionReason?: string | undefined;
}

export interface InlineSuppressionOptions {
  /** Current time for testing expiration (defaults to new Date()) */
  now?: Date | undefined;
  /** If true, directives are ignored and all violations remain active */
  ignoreSuppressions?: boolean | undefined;
}

export interface SuppressionMatchResult {
  isSuppressed: boolean;
  directive?: InlineDirective | undefined;
  rejectionReason?: string | undefined;
}

export interface RejectedInlineSuppression {
  line: number;
  reason: string;
  rule?: string | undefined;
  expires?: string | undefined;
  status: "missing_reason" | "expired" | "invalid_expiry" | "invalid_syntax";
}

/**
 * Matches inline suppression directives across comments (`//`, `#`, `/* ... * /`):
 * - Group 1: opener (`//`, `#`, `/*`)
 * - Group 2: optional `-next-line`
 * - Group 3: optional attribute/reason tail
 */
export const DIRECTIVE_REGEX =
  /(?:^|\s)(\/\/|#|\/\*)\s*secureflow-ignore(-next-line)?(?=$|\s|\[|:|\*\/)([^\r\n]*)$/i;

/**
 * Parse and validate a calendar date in YYYY-MM-DD format (UTC).
 * Validates days in month (including leap years) and requires exact matching.
 */
export function parseIsoDateUtc(dateStr: string): Date | null {
  const trimmed = dateStr.trim();
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(trimmed);
  if (!match) return null;

  const year = parseInt(match[1]!, 10);
  const month = parseInt(match[2]!, 10);
  const day = parseInt(match[3]!, 10);

  if (month < 1 || month > 12 || day < 1 || day > 31) return null;

  const date = new Date(Date.UTC(year, month - 1, day, 23, 59, 59, 999));

  if (
    date.getUTCFullYear() !== year ||
    date.getUTCMonth() !== month - 1 ||
    date.getUTCDate() !== day
  ) {
    return null;
  }

  return date;
}

/**
 * Parses a single line for an inline suppression directive.
 * Returns null if no directive pattern is found.
 */
export function parseInlineDirective(
  lineText: string,
  lineNum: number,
  now: Date = new Date(),
): InlineDirective | null {
  const match = DIRECTIVE_REGEX.exec(lineText);
  if (!match) return null;

  const opener = match[1];
  const isNextLine = Boolean(match[2]);
  let remainder = match[3] ?? "";
  if (opener === "/*") {
    remainder = remainder.replace(/\s*\*\/\s*$/, "");
  }
  remainder = remainder.trim();

  let rawReason = "";
  let hasReason = false;
  let rawExpiry: string | undefined;
  let rule: string | undefined;
  const rules: string[] = [];
  let syntaxError: string | undefined;

  const pushRuleTokens = (val: string) => {
    for (const part of val.split(",")) {
      const cleaned = part.trim();
      if (cleaned) rules.push(cleaned);
    }
  };

  if (remainder.startsWith("[")) {
    const closeIdx = remainder.indexOf("]");
    if (closeIdx === -1) {
      syntaxError = "Malformed inline suppression directive: missing closing ']'";
    } else {
      const bracketContent = remainder.slice(1, closeIdx).trim();
      remainder = remainder.slice(closeIdx + 1).trimStart();
      if (bracketContent) {
        for (const part of bracketContent.split(/[,;]+/)) {
          const trimmedPart = part.trim();
          if (!trimmedPart) continue;
          const eqIdx = trimmedPart.indexOf("=");
          if (eqIdx === -1) {
            pushRuleTokens(trimmedPart);
          } else {
            const key = trimmedPart.slice(0, eqIdx).trim().toLowerCase();
            const val = trimmedPart.slice(eqIdx + 1).trim();
            if ((key === "expires" || key === "until") && val) {
              rawExpiry = val;
            } else if ((key === "rule" || key === "rules") && val) {
              pushRuleTokens(val);
            } else {
              syntaxError = `Unknown suppression attribute "${key}"`;
            }
          }
        }
      }
    }
  }

  if (!syntaxError && remainder.startsWith(":")) {
    rawReason = remainder.slice(1).trim();
    hasReason = rawReason.length > 0;
  } else if (!syntaxError && remainder.length > 0) {
    let working = remainder;

    const quotedReasonMatch = /\breason\s*=\s*(?:"([^"]*)"|'([^']*)')/i.exec(working);
    if (quotedReasonMatch) {
      rawReason = (quotedReasonMatch[1] ?? quotedReasonMatch[2] ?? "").trim();
      hasReason = rawReason.length > 0;
      working =
        working.slice(0, quotedReasonMatch.index) +
        " " +
        working.slice(quotedReasonMatch.index + quotedReasonMatch[0].length);
    } else {
      const bareReasonMatch = /\breason\s*=\s*([^\s]*)/i.exec(working);
      if (bareReasonMatch) {
        const val = bareReasonMatch[1] ?? "";
        if (val.startsWith('"') || val.startsWith("'")) {
          syntaxError = "Malformed inline suppression directive: unterminated reason quote";
        } else {
          rawReason = val.trim();
          hasReason = rawReason.length > 0;
        }
        working =
          working.slice(0, bareReasonMatch.index) +
          " " +
          working.slice(bareReasonMatch.index + bareReasonMatch[0].length);
      }
    }

    const expiryMatch = /\b(?:until|expires)\s*=\s*([^\s]*)/i.exec(working);
    if (expiryMatch) {
      rawExpiry = (expiryMatch[1] ?? "").trim();
      working =
        working.slice(0, expiryMatch.index) +
        " " +
        working.slice(expiryMatch.index + expiryMatch[0].length);
    }

    if (!hasReason && !quotedReasonMatch) {
      const colonIdx = working.indexOf(":");
      if (colonIdx !== -1) {
        rawReason = working.slice(colonIdx + 1).trim();
        hasReason = rawReason.length > 0;
        working = working.slice(0, colonIdx);
      }
    }

    for (const token of working.trim().split(/\s+/)) {
      if (!token) continue;
      const eqIdx = token.indexOf("=");
      if (eqIdx !== -1) {
        const key = token.slice(0, eqIdx).trim().toLowerCase();
        const val = token.slice(eqIdx + 1).trim();
        if ((key === "rule" || key === "rules") && val) {
          pushRuleTokens(val);
        } else {
          syntaxError = `Malformed inline suppression token "${token}"`;
        }
      } else {
        pushRuleTokens(token);
      }
    }
  }
  
  let bracketError: string | undefined;

  if (bracketContent) {
    const parts = bracketContent
      .split(/[,;]+/)
      .map((part) => part.trim())
      .filter((part) => part.length > 0);
    for (const part of parts) {
      const eqIdx = part.indexOf("=");
      if (eqIdx === -1) {
        bracketError = `Malformed suppression attribute "${part}" (expected key=value)`;
        break;
      }
      const key = part.slice(0, eqIdx).trim().toLowerCase();
      const val = part.slice(eqIdx + 1).trim();
      if (key === "expires") {
        if (!val) {
          bracketError = 'Missing expiration date in "expires="';
          break;
        }
        if (rawExpiry !== undefined) {
          bracketError = 'Duplicate "expires" attribute';
          break;
        }
        rawExpiry = val;
      } else if (key === "rule") {
        if (!val) {
          bracketError = 'Missing rule filter in "rule="';
          break;
        }
        if (rule !== undefined) {
          bracketError = 'Duplicate "rule" attribute';
          break;
        }
        rule = val;
      } else {
        bracketError = `Unknown suppression attribute "${key}"`;
        break;
      }
    }
  }

  if (rules.length > 0) {
    rule = rules.join(",");
  }

  let isValid = true;
  let rejectionReason: string | undefined;
  let expiresDate: Date | undefined;

  if (syntaxError) {
    isValid = false;
    rejectionReason = syntaxError;
  } else if (!hasReason) {
    isValid = false;
    rejectionReason = "Missing required suppression justification reason";
  } else if (bracketError) {
    isValid = false;
    rejectionReason = bracketError;
  } else if (rawExpiry !== undefined) {
    const parsed = parseIsoDateUtc(rawExpiry);
    if (!parsed) {
      isValid = false;
      rejectionReason = `Malformed expiration date "${rawExpiry}" (expected YYYY-MM-DD)`;
    } else {
      expiresDate = parsed;
      if (now.getTime() > parsed.getTime()) {
        isValid = false;
        rejectionReason = `Suppression directive expired on ${rawExpiry}`;
      }
    }
  }

  return {
    line: lineNum,
    reason: rawReason,
    hasReason,
    rawExpiry,
    expiresDate,
    rule,
    ...(rules.length > 0 ? { rules } : {}),
    ...(isNextLine ? { isNextLine: true } : {}),
    isValid,
    rejectionReason,
  };
}

/**
 * Scans entire content line-by-line to collect all inline directives.
 */
export function parseAllDirectives(
  content: string,
  now: Date = new Date(),
): Map<number, InlineDirective> {
  const directives = new Map<number, InlineDirective>();
  const lines = content.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    const lineText = lines[i]!;
    const directive = parseInlineDirective(lineText, lineNum, now);
    if (directive) {
      directives.set(lineNum, directive);
    }
  }

  return directives;
}

/**
 * Checks if a violation matches an optional directive rule filter by ruleId or reason.
 */
function matchesRule(
  violation: Pick<Violation, "reason" | "ruleId">,
  directive: InlineDirective,
): boolean {
  const rules = directive.rules ?? (directive.rule ? [directive.rule] : []);
  if (rules.length === 0) return true;

  const candidates = [violation.ruleId, violation.reason]
    .filter((v): v is string => typeof v === "string" && v.trim().length > 0)
    .map((v) => v.toLowerCase().trim());

  return rules.some((r) => {
    const target = r.toLowerCase().trim();
    if (!target || target === "*" || target === "all") return true;
    return candidates.some(
      (actual) => actual === target || actual.includes(target) || target.includes(actual),
    );
  });
}

/**
 * Determines whether a violation is suppressed by a directive on the same line (trailing)
 * or on the immediately preceding line.
 */
export function isViolationSuppressed(
  violation: Violation,
  directivesByLine: Map<number, InlineDirective>,
  options?: InlineSuppressionOptions,
): SuppressionMatchResult {
  if (options?.ignoreSuppressions || !Number.isFinite(violation.line) || violation.line < 1) {
    return { isSuppressed: false };
  }

  // Check 1: Directive on the same line as the violation (trailing comment, unless -next-line)
  const sameLineDirective = directivesByLine.get(violation.line);
  if (sameLineDirective && !sameLineDirective.isNextLine) {
    if (matchesRule(violation, sameLineDirective)) {
      if (!sameLineDirective.isValid) {
        return {
          isSuppressed: false,
          directive: sameLineDirective,
          rejectionReason: sameLineDirective.rejectionReason,
        };
      }
      return {
        isSuppressed: true,
        directive: sameLineDirective,
      };
    }
  }

  // Check 2: Directive on the immediately preceding line
  if (violation.line > 1) {
    const prevLineDirective = directivesByLine.get(violation.line - 1);
    if (prevLineDirective) {
      if (matchesRule(violation, prevLineDirective)) {
        if (!prevLineDirective.isValid) {
          return {
            isSuppressed: false,
            directive: prevLineDirective,
            rejectionReason: prevLineDirective.rejectionReason,
          };
        }
        return {
          isSuppressed: true,
          directive: prevLineDirective,
        };
      }
    }
    return {
      isSuppressed: true,
      directive,
    };
  }
  
  const candidates = [directivesByLine.get(violation.line)];
  if (violation.line > 1) {
    candidates.push(directivesByLine.get(violation.line - 1));
  }

  for (const directive of candidates) {
    if (!directive || !matchesRule(violation, directive.rule)) {
      continue;
    }
    if (!directive.isValid) {
      return {
        isSuppressed: false,
        directive,
        rejectionReason: directive.rejectionReason,
      };
    }
    return {
      isSuppressed: true,
      directive,
    };
  }

  return { isSuppressed: false };
}

function classifyRejectedStatus(directive: InlineDirective): RejectedInlineSuppression["status"] {
  if (!directive.hasReason && !directive.rejectionReason?.startsWith("Malformed")) {
    return "missing_reason";
  }
  if (directive.rejectionReason?.includes("expired on")) {
    return "expired";
  }
  if (directive.rejectionReason?.includes("Malformed expiration date")) {
    return "invalid_expiry";
  }
  return "invalid_syntax";
}

/**
 * Applies inline suppressions to a list of violations for a given file content.
 * Returns partitioned active, suppressed, and rejected/expired suppressions.
 */
export function applyInlineSuppressions(
  violations: Violation[],
  content: string,
  options?: InlineSuppressionOptions,
): {
  activeViolations: Violation[];
  suppressedViolations: Violation[];
  rejectedSuppressions: RejectedInlineSuppression[];
} {
  if (options?.ignoreSuppressions) {
    return {
      activeViolations: violations ? [...violations] : [],
      suppressedViolations: [],
      rejectedSuppressions: [],
    };
  }

  const now = options?.now || new Date();
  const directives = parseAllDirectives(content, now);
  const rejectedSuppressions: RejectedInlineSuppression[] = [];
  const recordedInvalidLines = new Set<number>();

  const recordRejection = (directive: InlineDirective) => {
    if (recordedInvalidLines.has(directive.line)) return;
    recordedInvalidLines.add(directive.line);
    rejectedSuppressions.push({
      line: directive.line,
      reason: directive.rejectionReason || "Invalid inline suppression directive",
      ...(directive.rule ? { rule: directive.rule } : {}),
      ...(directive.rawExpiry ? { expires: directive.rawExpiry } : {}),
      status: classifyRejectedStatus(directive),
    });
  };

  if (!violations || violations.length === 0) {
    for (const directive of directives.values()) {
      if (!directive.isValid) {
        recordRejection(directive);
      }
    }
    return { activeViolations: [], suppressedViolations: [], rejectedSuppressions };
  }

  const activeViolations: Violation[] = [];
  const suppressedViolations: Violation[] = [];

  for (const violation of violations) {
    const match = isViolationSuppressed(violation, directives, options);
    if (match.isSuppressed && match.directive) {
      const suppressed: Violation = {
        ...violation,
        suppression: {
          reason: match.directive.reason,
          expires: match.directive.rawExpiry,
          line: match.directive.line,
        },
      };
      suppressedViolations.push(suppressed);
    } else {
      if (match.directive && !match.directive.isValid) {
        recordRejection(match.directive);
      }
      activeViolations.push(violation);
    }
  }

  for (const directive of directives.values()) {
    if (!directive.isValid) {
      recordRejection(directive);
    }
  }

  return { activeViolations, suppressedViolations, rejectedSuppressions };
}

/**
 * Returns true if any cached suppressed violation carries an expired or malformed expiry date
 * relative to `now`, so callers know not to reuse stale cached suppression results.
 */
export function hasExpiredSuppression(
  suppressedViolations: Violation[] | undefined,
  now: Date = new Date(),
): boolean {
  if (!suppressedViolations || suppressedViolations.length === 0) {
    return false;
  }
  const nowMs = now.getTime();
  for (const violation of suppressedViolations) {
    const rawExpiry = violation.suppression?.expires;
    if (!rawExpiry) {
      continue;
    }
    const parsed = parseIsoDateUtc(rawExpiry);
    if (!parsed || nowMs > parsed.getTime()) {
      return true;
    }
  }
  return false;
}
