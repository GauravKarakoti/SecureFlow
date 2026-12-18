import { parseUnifiedPatch } from "./diff";
import { maskSecrets } from "./secret-masking";
import { normalizeSeverity, type Severity, type StoredSeverity } from "@/lib/severity";
import type { ScanFinding, FileChange } from "./scanner";

/**
 * An inline suppression directive parsed from unified diff patch lines or source content.
 * Supported syntaxes (trailing on same line or on the immediately preceding line):
 *   // secureflow-ignore: <reason>
 *   # secureflow-ignore: <reason>
 *   /* secureflow-ignore: <reason> *\/
 *   // secureflow-ignore[expires=YYYY-MM-DD]: <reason>
 *   // secureflow-ignore RULE_ID reason="..." until=YYYY-MM-DD
 *   # secureflow-ignore RULE_ID reason="..." until=YYYY-MM-DD
 *   /* secureflow-ignore RULE_ID reason="..." until=YYYY-MM-DD *\/
 *   // secureflow-ignore-next-line RULE_ID reason="..." until=YYYY-MM-DD
 */
export interface InlineDirective {
  file: string;
  line: number;
  rawReason: string;
  hasReason: boolean;
  rules?: string[];
  isNextLine?: boolean;
  rawExpiry?: string;
  expiresDate?: Date;
  isMalformedExpiry?: boolean;
  invalidSyntaxReason?: string;
}

export interface SuppressedFinding {
  severity: Severity | StoredSeverity;
  type: string;
  fileLocation: string;
  line?: number;
  ruleId?: string;
  reason: string;
  expires?: string;
  originalFinding: ScanFinding;
}

export type RejectedSuppressionStatus =
  "missing_reason" | "expired" | "invalid_expiry" | "invalid_syntax" | "critical_forbidden";

export interface RejectedSuppression {
  fileLocation: string;
  line?: number;
  reason: string;
  findingType?: string;
  severity?: string;
  ruleId?: string;
  status?: RejectedSuppressionStatus;
}

export interface InlineSuppressionResult {
  activeFindings: ScanFinding[];
  suppressedFindings: SuppressedFinding[];
  rejectedSuppressions: RejectedSuppression[];
  suppressedCount: number;
  rejectedCount: number;
}

export interface InlineSuppressionOptions {
  now?: Date;
}

/**
 * Regular expression matching inline suppression directives in comments:
 * - Group 1 captures the `: <reason>` text when using colon syntax for backwards compatibility
 * - Group 2 captures `RULE_ID reason="..." until=YYYY-MM-DD` tail syntax
 */
export const INLINE_DIRECTIVE_REGEX =
  /(?:^|\s)(?:\/\/|#|\/\*)\s*secureflow-ignore(?:-next-line)?(?:\s*\[[^\]]*\])?(?:(?:\s*:\s*(.*))|(\s+[^\r\n]*))?$/i;

/** Internal regex capturing opener, optional `-next-line`, and directive tail */
const DIRECTIVE_PARSER_REGEX =
  /(?:^|\s)(\/\/|#|\/\*)\s*secureflow-ignore(-next-line)?(?=$|\s|\[|:|\*\/)([^\r\n]*)$/i;

/**
 * Parse and validate a calendar date in YYYY-MM-DD format (UTC).
 * Rejects non-date formats, invalid days (e.g. 2026-02-31), out-of-range months, or trailing data.
 */
export function parseIsoDateUtc(dateStr: string): Date | null {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(dateStr.trim());
  if (!match) return null;

  const year = parseInt(match[1], 10);
  const month = parseInt(match[2], 10);
  const day = parseInt(match[3], 10);

  if (month < 1 || month > 12 || day < 1 || day > 31) return null;

  const date = new Date(Date.UTC(year, month - 1, day, 23, 59, 59, 999));

  // Check if year/month/day roundtrips correctly (guards against leap year / month day overflow e.g. Feb 31)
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
 * Sanitize an untrusted suppression reason:
 * - Capped at 200 characters
 * - Disarm @mention notifications using zero-width spaces
 * - Escape backticks to avoid markdown code span / block breaking
 * - Escape HTML special characters
 * - Redact secrets using the existing secret masking engine
 */
export function sanitizeSuppressionReason(rawReason: string): string {
  if (!rawReason) return "";

  // 1. Cap raw input at 200 characters per specification
  let reason = rawReason.trim().slice(0, 200);

  // Normalize any CRLF linebreaks to single spaces
  reason = reason.replace(/[\r\n]+/g, " ");

  // 2. Disarm @mention pings by inserting a zero-width space after '@'
  reason = reason.replace(/@([a-zA-Z0-9_\-]+)/g, "@\u200B$1");

  // 3. Escape markdown backticks to prevent breaking markdown formatting
  reason = reason.replace(/`/g, "\\`");

  // 4. Escape HTML tags to prevent HTML injection in markdown
  reason = reason.replace(/</g, "&lt;").replace(/>/g, "&gt;");

  // 5. Mask any embedded secrets using the existing secret masking rules
  reason = maskSecrets(reason);

  return reason;
}

function parseInlineDirectiveLine(
  content: string,
  lineNumber: number,
  filename: string = "",
): InlineDirective | null {
  const match = content.match(DIRECTIVE_PARSER_REGEX);
  if (!match) return null;

  const opener = match[1];
  const isNextLine = Boolean(match[2]);
  let remainder = match[3] ?? "";
  if (opener === "/*") {
    remainder = remainder.replace(/\s*\*\/\s*$/, "");
  }
  remainder = remainder.trim();

  const rules: string[] = [];
  let rawReason = "";
  let hasReason = false;
  let rawExpiry: string | undefined;
  let expiresDate: Date | undefined;
  let isMalformedExpiry: boolean | undefined;
  let invalidSyntaxReason: string | undefined;

  const addRuleTokens = (raw: string) => {
    for (const token of raw.split(",")) {
      const cleaned = token.trim();
      if (cleaned) rules.push(cleaned);
    }
  };

  // Optional leading `[attributes]` / `[RULE_A, RULE_B]`
  if (remainder.startsWith("[")) {
    const closeIdx = remainder.indexOf("]");
    if (closeIdx === -1) {
      invalidSyntaxReason = "Suppression ignored: unclosed '[' in directive";
    } else {
      const rawAttrs = remainder.slice(1, closeIdx).trim();
      remainder = remainder.slice(closeIdx + 1).trimStart();
      if (rawAttrs) {
        for (const part of rawAttrs.split(/[,;]+/)) {
          const trimmedPart = part.trim();
          if (!trimmedPart) continue;
          const eqIdx = trimmedPart.indexOf("=");
          if (eqIdx === -1) {
            addRuleTokens(trimmedPart);
          } else {
            const key = trimmedPart.slice(0, eqIdx).trim().toLowerCase();
            const val = trimmedPart.slice(eqIdx + 1).trim();
            if (key === "expires" || key === "until") {
              rawExpiry = val;
              const parsedDate = parseIsoDateUtc(rawExpiry);
              if (parsedDate) {
                expiresDate = parsedDate;
              } else {
                isMalformedExpiry = true;
              }
            } else if (key === "rule" || key === "rules") {
              addRuleTokens(val);
            } else {
              invalidSyntaxReason = `Suppression ignored: unknown attribute "${key}"`;
            }
          }
        }
      }
    }
  }

  if (remainder.startsWith(":")) {
    // Classic `: <reason>` form
    rawReason = remainder.slice(1).trim();
    hasReason = rawReason.length > 0;
  } else if (remainder.length > 0) {
    let working = remainder;

    // 1. Extract quoted reason="..." / reason='...' (or unquoted single token / empty reason=)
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
          invalidSyntaxReason = "Suppression ignored: unterminated quote in reason";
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

    // 2. Extract until=YYYY-MM-DD or expires=YYYY-MM-DD
    const expiryMatch = /\b(?:until|expires)\s*=\s*([^\s]*)/i.exec(working);
    if (expiryMatch) {
      rawExpiry = (expiryMatch[1] ?? "").trim();
      const parsedDate = parseIsoDateUtc(rawExpiry);
      if (parsedDate) {
        expiresDate = parsedDate;
      } else {
        isMalformedExpiry = true;
      }
      working =
        working.slice(0, expiryMatch.index) +
        " " +
        working.slice(expiryMatch.index + expiryMatch[0].length);
    }

    // 3. Support optional colon reason after bare ruleId / attributes: `SEC_SQLI until=2026-12-31: reason`
    if (!hasReason && !quotedReasonMatch) {
      const colonIdx = working.indexOf(":");
      if (colonIdx !== -1) {
        rawReason = working.slice(colonIdx + 1).trim();
        hasReason = rawReason.length > 0;
        working = working.slice(0, colonIdx);
      }
    }

    // 4. Parse remaining tokens (e.g. bare RULE_ID, rule=RULE_ID, or unknown key=value)
    for (const token of working.trim().split(/\s+/)) {
      if (!token) continue;
      const eqIdx = token.indexOf("=");
      if (eqIdx !== -1) {
        const key = token.slice(0, eqIdx).trim().toLowerCase();
        const val = token.slice(eqIdx + 1).trim();
        if (key === "rule" || key === "rules") {
          addRuleTokens(val);
        } else {
          invalidSyntaxReason = `Suppression ignored: invalid token "${token}"`;
        }
      } else {
        addRuleTokens(token);
      }
    }
  }

  const directive: InlineDirective = {
    file: filename,
    line: lineNumber,
    rawReason,
    hasReason,
  };

  if (rules.length > 0) directive.rules = rules;
  if (isNextLine) directive.isNextLine = true;
  if (rawExpiry !== undefined) directive.rawExpiry = rawExpiry;
  if (expiresDate !== undefined) directive.expiresDate = expiresDate;
  if (isMalformedExpiry !== undefined) directive.isMalformedExpiry = isMalformedExpiry;
  if (invalidSyntaxReason !== undefined) directive.invalidSyntaxReason = invalidSyntaxReason;

  return directive;
}

/**
 * Extract all inline suppression directives from full file content (1-based lines).
 */
export function extractDirectivesFromContent(
  content: string,
  filename: string = "",
): InlineDirective[] {
  if (!content) return [];

  const directives: InlineDirective[] = [];
  const lines = content.replace(/\r\n/g, "\n").split("\n");
  for (let i = 0; i < lines.length; i++) {
    const directive = parseInlineDirectiveLine(lines[i] ?? "", i + 1, filename);
    if (directive) {
      directives.push(directive);
    }
  }
  return directives;
}

/**
 * Extract all inline suppression directives from a unified diff patch.
 * Reuses parseUnifiedPatch from diff.ts for authoritative line numbers.
 */
export function extractDirectivesFromPatch(
  patch: string,
  filename: string = "",
): InlineDirective[] {
  if (!patch) return [];

  const parsed = parseUnifiedPatch(patch);
  const directives: InlineDirective[] = [];

  for (const line of parsed.lines) {
    const directive = parseInlineDirectiveLine(line.content, line.number, filename);
    if (directive) {
      directives.push(directive);
    }
  }

  return directives;
}

function normalizePath(p: string): string {
  return p
    .replace(/^[ab]\//, "")
    .replace(/^\.\//, "")
    .trim();
}

function ruleMatchesFinding(finding: ScanFinding, directive: InlineDirective): boolean {
  if (!directive.rules || directive.rules.length === 0) return true;

  const extraRuleId = (finding as { ruleId?: unknown }).ruleId;
  const candidates = [
    finding.type,
    typeof extraRuleId === "string" ? extraRuleId : undefined,
    finding.cwe,
    finding.policyName,
    ...(finding.matchedSignatures ?? []),
  ]
    .filter((v): v is string => typeof v === "string" && v.trim().length > 0)
    .map((v) => v.trim().toUpperCase());

  if (candidates.length === 0) return false;

  return directive.rules.some((rawRule) => {
    const rule = rawRule.trim().toUpperCase();
    if (!rule || rule === "*" || rule === "ALL") return true;
    return candidates.some((cand) => {
      if (cand === rule) return true;
      // Avoid CWE-8 matching CWE-89
      if (/^CWE-\d+$/i.test(rule) || /^CWE-\d+$/i.test(cand)) return false;
      return cand.includes(rule);
    });
  });
}

function pickDirectiveForFinding(
  finding: ScanFinding,
  lineMap: Map<number, InlineDirective>,
): InlineDirective | undefined {
  if (typeof finding.lineStart !== "number") return undefined;

  const sameLine = lineMap.get(finding.lineStart);
  const prevLine = finding.lineStart > 1 ? lineMap.get(finding.lineStart - 1) : undefined;

  const candidates = [sameLine && !sameLine.isNextLine ? sameLine : undefined, prevLine].filter(
    (d): d is InlineDirective => d !== undefined,
  );

  for (const directive of candidates) {
    if (ruleMatchesFinding(finding, directive)) {
      return directive;
    }
  }
  return undefined;
}

/**
 * Apply inline suppression comments with guardrails:
 * 1. Directive sits on finding's line (`lineStart`) or directly above it (`lineStart - 1`), and matches any optional RULE_ID filter.
 * 2. Reason required: directives with no reason do nothing, finding stays, reported as ignored.
 * 3. No inline suppression of CRITICAL findings: finding stays, reported as rejected.
 * 4. Expiry & syntax validation:
 *    - Invalid syntax or malformed expiry dates keep finding active, reported as rejected.
 *    - Expired directives (UTC clock > expiry day end) keep finding active, reported as expired.
 * 5. Untrusted reasons are capped at 200 characters, secrets masked, @mentions disarmed.
 * 6. Returns filtered active findings alongside audit trail of suppressed and rejected items.
 */
export function applyInlineSuppression(
  findings: ScanFinding[],
  files: readonly FileChange[],
  options: InlineSuppressionOptions = {},
): InlineSuppressionResult {
  const now = options.now ?? new Date();
  const activeFindings: ScanFinding[] = [];
  const suppressedFindings: SuppressedFinding[] = [];
  const rejectedSuppressions: RejectedSuppression[] = [];

  // Map of normalized filename -> Map<line, InlineDirective>
  const fileDirectivesMap = new Map<string, Map<number, InlineDirective>>();

  for (const file of files) {
    let directives: InlineDirective[] = [];
    if (file.patch) {
      directives = extractDirectivesFromPatch(file.patch, file.filename);
    } else if (file.content) {
      directives = extractDirectivesFromContent(file.content, file.filename);
    }
    if (directives.length === 0) continue;

    const lineMap = new Map<number, InlineDirective>();
    for (const d of directives) {
      lineMap.set(d.line, d);
    }
    const norm = normalizePath(file.filename);
    fileDirectivesMap.set(norm, lineMap);
    if (norm !== file.filename) {
      fileDirectivesMap.set(file.filename, lineMap);
    }
  }

  const matchedDirectives = new Set<InlineDirective>();

  for (const f of findings) {
    const normLoc = normalizePath(f.fileLocation);
    const lineMap = fileDirectivesMap.get(normLoc) ?? fileDirectivesMap.get(f.fileLocation);

    if (!lineMap || typeof f.lineStart !== "number") {
      activeFindings.push(f);
      continue;
    }

    const directive = pickDirectiveForFinding(f, lineMap);

    if (!directive) {
      activeFindings.push(f);
      continue;
    }

    matchedDirectives.add(directive);
    const matchedRuleLabel = directive.rules?.join(",");

    // Rule 4a: Invalid syntax guard
    if (directive.invalidSyntaxReason) {
      activeFindings.push(f);
      rejectedSuppressions.push({
        fileLocation: f.fileLocation,
        line: directive.line,
        reason: directive.invalidSyntaxReason,
        findingType: f.type,
        severity: String(f.severity),
        ...(matchedRuleLabel ? { ruleId: matchedRuleLabel } : {}),
        status: "invalid_syntax",
      });
      continue;
    }

    // Rule 2: Reason required
    if (!directive.hasReason) {
      activeFindings.push(f);
      rejectedSuppressions.push({
        fileLocation: f.fileLocation,
        line: directive.line,
        reason: "Suppression ignored: directive requires a stated reason",
        findingType: f.type,
        severity: String(f.severity),
        ...(matchedRuleLabel ? { ruleId: matchedRuleLabel } : {}),
        status: "missing_reason",
      });
      continue;
    }

    // Rule 3: No inline suppression of CRITICAL findings
    const normalizedSev = normalizeSeverity(f.severity);
    if (normalizedSev === "CRITICAL") {
      activeFindings.push(f);
      rejectedSuppressions.push({
        fileLocation: f.fileLocation,
        line: directive.line,
        reason: "Suppression rejected: inline suppression of CRITICAL findings is not permitted",
        findingType: f.type,
        severity: "CRITICAL",
        ...(matchedRuleLabel ? { ruleId: matchedRuleLabel } : {}),
        status: "critical_forbidden",
      });
      continue;
    }

    // Rule 4b: Expiry checks
    if (directive.isMalformedExpiry && directive.rawExpiry !== undefined) {
      activeFindings.push(f);
      rejectedSuppressions.push({
        fileLocation: f.fileLocation,
        line: directive.line,
        reason: `Suppression ignored: invalid expiry date "${directive.rawExpiry}" (must be YYYY-MM-DD)`,
        findingType: f.type,
        severity: String(f.severity),
        ...(matchedRuleLabel ? { ruleId: matchedRuleLabel } : {}),
        status: "invalid_expiry",
      });
      continue;
    }

    if (directive.expiresDate && directive.rawExpiry) {
      // Suppression is honoured through the whole expiry date in UTC.
      // It is expired from the next UTC day onward.
      if (now.getTime() > directive.expiresDate.getTime()) {
        activeFindings.push(f);
        rejectedSuppressions.push({
          fileLocation: f.fileLocation,
          line: directive.line,
          reason: `Suppression expired on ${directive.rawExpiry}`,
          findingType: f.type,
          severity: String(f.severity),
          ...(matchedRuleLabel ? { ruleId: matchedRuleLabel } : {}),
          status: "expired",
        });
        continue;
      }
    }

    // Valid suppression: remove from active findings, record in suppressed
    const safeReason = sanitizeSuppressionReason(directive.rawReason);
    const suppressed: SuppressedFinding = {
      severity: normalizeSeverity(f.severity),
      type: f.type,
      fileLocation: f.fileLocation,
      line: f.lineStart,
      reason: safeReason,
      originalFinding: f,
    };
    if (matchedRuleLabel) {
      suppressed.ruleId = matchedRuleLabel;
    }
    if (directive.rawExpiry) {
      suppressed.expires = directive.rawExpiry;
    }
    suppressedFindings.push(suppressed);
  }

  // Audit trail: capture any unused invalid, unreasoned, or expired directives so they appear in summary/audit log
  const seenDirectiveRefs = new Set<InlineDirective>();
  for (const [, lineMap] of fileDirectivesMap) {
    for (const directive of lineMap.values()) {
      if (matchedDirectives.has(directive) || seenDirectiveRefs.has(directive)) continue;
      seenDirectiveRefs.add(directive);
      const matchedRuleLabel = directive.rules?.join(",");
      if (directive.invalidSyntaxReason) {
        rejectedSuppressions.push({
          fileLocation: directive.file,
          line: directive.line,
          reason: directive.invalidSyntaxReason,
          ...(matchedRuleLabel ? { ruleId: matchedRuleLabel } : {}),
          status: "invalid_syntax",
        });
      } else if (!directive.hasReason) {
        rejectedSuppressions.push({
          fileLocation: directive.file,
          line: directive.line,
          reason: "Suppression ignored: directive requires a stated reason",
          ...(matchedRuleLabel ? { ruleId: matchedRuleLabel } : {}),
          status: "missing_reason",
        });
      } else if (directive.isMalformedExpiry && directive.rawExpiry !== undefined) {
        rejectedSuppressions.push({
          fileLocation: directive.file,
          line: directive.line,
          reason: `Suppression ignored: invalid expiry date "${directive.rawExpiry}" (must be YYYY-MM-DD)`,
          ...(matchedRuleLabel ? { ruleId: matchedRuleLabel } : {}),
          status: "invalid_expiry",
        });
      } else if (
        directive.expiresDate &&
        directive.rawExpiry &&
        now.getTime() > directive.expiresDate.getTime()
      ) {
        rejectedSuppressions.push({
          fileLocation: directive.file,
          line: directive.line,
          reason: `Suppression expired on ${directive.rawExpiry}`,
          ...(matchedRuleLabel ? { ruleId: matchedRuleLabel } : {}),
          status: "expired",
        });
      }
    }
  }

  return {
    activeFindings,
    suppressedFindings,
    rejectedSuppressions,
    suppressedCount: suppressedFindings.length,
    rejectedCount: rejectedSuppressions.length,
  };
}

/**
 * Builds structured, secret-masked metadata entries for persisting inline
 * suppression activity in the Prisma audit log (#2923).
 */
export function buildInlineSuppressionAuditMetadata(
  result: Pick<InlineSuppressionResult, "suppressedFindings" | "rejectedSuppressions">,
) {
  return {
    inlineSuppressedCount: result.suppressedFindings.length,
    inlineRejectedCount: result.rejectedSuppressions.length,
    inlineSuppressions: result.suppressedFindings.map((s) => ({
      fileLocation: s.fileLocation,
      line: s.line ?? null,
      type: s.type,
      severity: String(s.severity),
      ruleId: s.ruleId ?? null,
      reason: maskSecrets(s.reason),
      expires: s.expires ?? null,
    })),
    rejectedSuppressions: result.rejectedSuppressions.map((r) => ({
      fileLocation: r.fileLocation,
      line: r.line ?? null,
      findingType: r.findingType ?? null,
      severity: r.severity ?? null,
      ruleId: r.ruleId ?? null,
      status: r.status ?? null,
      reason: maskSecrets(r.reason),
    })),
  };
}
