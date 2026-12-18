/**
 * Deterministic JWT Misuse Detection Security Rules (#2134)
 *
 * Detects authentication bugs in JSON Web Token handling across JS/TS (`jsonwebtoken`)
 * and Python (`PyJWT`):
 * 1. Missing signature or expiration verification (`SEC_JWT_MISSING_VERIFICATION`, CWE-347)
 *    - `jwt.decode(...)` without signature verification (`verify=False`, `verify_signature: False`)
 *    - `ignoreExpiration: true` / `verify_exp: False`
 * 2. Insecure `none` algorithm (`SEC_JWT_NONE_ALGORITHM`, CWE-327)
 *    - `algorithms: ["none"]` / `algorithm: "none"`
 * 3. Hardcoded or short literal signing secrets (`SEC_JWT_WEAK_LITERAL_SECRET`, CWE-798)
 *    - Signing or verifying with string literals or short hardcoded keys instead of env/secret manager
 * 4. Excessive or missing-limit token expiration (`SEC_JWT_EXCESSIVE_EXPIRY`, CWE-613)
 *    - `expiresIn` / `exp` / `timedelta(...)` exceeding configurable `maxExpirySeconds` (default 24h)
 */

import { parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import type { Severity } from "@/lib/severity";

export const JWT_RULE_IDS = {
  MISSING_VERIFICATION: "SEC_JWT_MISSING_VERIFICATION",
  NONE_ALGORITHM: "SEC_JWT_NONE_ALGORITHM",
  WEAK_LITERAL_SECRET: "SEC_JWT_WEAK_LITERAL_SECRET",
  EXCESSIVE_EXPIRY: "SEC_JWT_EXCESSIVE_EXPIRY",
} as const;

export type JwtRuleId = (typeof JWT_RULE_IDS)[keyof typeof JWT_RULE_IDS];

export const DEFAULT_JWT_MAX_EXPIRY_SECONDS = 86_400; // 24 hours
export const MIN_RECOMMENDED_SECRET_LENGTH = 32;

export interface JwtRuleFinding {
  ruleId: JwtRuleId;
  cwe: "CWE-347" | "CWE-327" | "CWE-798" | "CWE-613";
  severity: Severity;
  type: "Vulnerability" | "Secret" | "Misconfig";
  fileLocation: string;
  lineStart: number;
  lineEnd: number;
  snippet: string;
  description: string;
  oneLineFix: string;
  remediation: string;
}

export interface JwtRuleOptions {
  enabled?: boolean;
  disabledRules?: string[];
  maxExpirySeconds?: number;
  repositoryId?: string;
}

interface AnalyzedLine {
  number: number;
  content: string;
  kind?: "added" | "context";
}

function isJsLikeFile(filename: string): boolean {
  return /\.(?:[cm]?[jt]sx?)$/i.test(filename);
}

function isPythonFile(filename: string): boolean {
  return /\.pyw?$/i.test(filename);
}

function isSupportedFile(filename: string): boolean {
  return isJsLikeFile(filename) || isPythonFile(filename);
}

function isCommentLine(line: string, isPython: boolean): boolean {
  const trimmed = line.trim();
  if (!trimmed) return true;
  if (isPython) return trimmed.startsWith("#");
  return trimmed.startsWith("//") || trimmed.startsWith("/*") || trimmed.startsWith("*");
}

function extractLines(source: string): AnalyzedLine[] {
  const isDiff =
    source.includes("@@ ") &&
    (source.includes("\n+") || source.startsWith("+") || source.includes("--- "));

  if (isDiff) {
    const parsed = parseUnifiedPatch(source);
    return parsed.lines;
  }

  return source.split(/\r?\n/).map((content, idx) => ({
    number: idx + 1,
    content,
    kind: "added",
  }));
}

/**
 * Safely evaluates simple integer multiplication expressions such as `24 * 60 * 60`.
 */
function evalNumericProduct(expr: string): number | null {
  const clean = expr.trim();
  if (!/^\d+(?:\s*\*\s*\d+)*$/.test(clean)) return null;
  let product = 1;
  for (const part of clean.split("*")) {
    const num = Number(part.trim());
    if (!Number.isFinite(num)) return null;
    product *= num;
  }
  return product;
}

/**
 * Parses `jsonwebtoken`-style duration strings or numeric seconds (e.g. "7d", "24h", "3600").
 */
export function parseJwtDurationSeconds(raw: string): number | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;

  const quoted = /^['"]([^'"]+)['"]$/.exec(trimmed);
  const unwrapped = (quoted ? quoted[1] : trimmed).trim();
  const lower = unwrapped.toLowerCase();

  if (/^(?:never|none|infinite|infinity|unlimited)$/.test(lower)) {
    return Number.POSITIVE_INFINITY;
  }

  const durMatch =
    /^(\d+(?:\.\d+)?)\s*(ms|s|sec|secs|second|seconds|m|min|mins|minute|minutes|h|hr|hrs|hour|hours|d|day|days|w|wk|wks|week|weeks|y|yr|yrs|year|years)$/i.exec(
      lower,
    );
  if (durMatch) {
    const amount = Number(durMatch[1]);
    const unit = durMatch[2].toLowerCase();
    if (unit === "ms") return amount / 1000;
    if (unit.startsWith("s")) return amount;
    if (unit.startsWith("m")) return amount * 60;
    if (unit.startsWith("h")) return amount * 3600;
    if (unit.startsWith("d")) return amount * 86400;
    if (unit.startsWith("w")) return amount * 604800;
    if (unit.startsWith("y")) return amount * 31536000;
    return null;
  }

  return evalNumericProduct(unwrapped);
}

/**
 * Parses Python `timedelta(...)` arguments into total seconds.
 */
function parsePythonTimedeltaSeconds(argsBody: string): number | null {
  let totalSeconds = 0;
  let matched = false;
  const kwRegex = /(weeks|days|hours|minutes|seconds)\s*=\s*(\d+(?:\s*\*\s*\d+)*)/gi;
  let m: RegExpExecArray | null;
  while ((m = kwRegex.exec(argsBody)) !== null) {
    const val = evalNumericProduct(m[2]);
    if (val === null) continue;
    matched = true;
    const unit = m[1].toLowerCase();
    if (unit === "weeks") totalSeconds += val * 604800;
    else if (unit === "days") totalSeconds += val * 86400;
    else if (unit === "hours") totalSeconds += val * 3600;
    else if (unit === "minutes") totalSeconds += val * 60;
    else if (unit === "seconds") totalSeconds += val;
  }

  if (matched) return totalSeconds;

  // Positional timedelta(days) -> first argument is days in Python
  const posMatch = /^\s*(\d+(?:\s*\*\s*\d+)*)\s*(?:,|$)/.exec(argsBody);
  if (posMatch) {
    const days = evalNumericProduct(posMatch[1]);
    if (days !== null) return days * 86400;
  }
  return null;
}

/**
 * Collects balanced parentheses for a `jwt.<fn>(...)` call starting at `startLineIdx`.
 */
function collectCallSpan(
  lines: AnalyzedLine[],
  startLineIdx: number,
  openCol: number,
): { text: string; endLineIdx: number } {
  let depth = 0;
  let started = false;
  const parts: string[] = [];
  const limit = Math.min(lines.length, startLineIdx + 20);

  for (let i = startLineIdx; i < limit; i++) {
    const content = lines[i].content;
    const colStart = i === startLineIdx ? openCol : 0;
    parts.push(i === startLineIdx ? content.slice(openCol) : content);

    for (let c = colStart; c < content.length; c++) {
      const ch = content[c];
      if (ch === "(") {
        depth++;
        started = true;
      } else if (ch === ")") {
        depth--;
        if (started && depth === 0) {
          return { text: parts.join("\n"), endLineIdx: i };
        }
      }
    }
  }

  return { text: parts.join("\n"), endLineIdx: Math.min(lines.length - 1, startLineIdx + 1) };
}

function splitTopLevelArgs(callText: string): string[] {
  const openIdx = callText.indexOf("(");
  const closeIdx = callText.lastIndexOf(")");
  const inner =
    openIdx !== -1 && closeIdx > openIdx ? callText.slice(openIdx + 1, closeIdx) : callText;

  const args: string[] = [];
  let current = "";
  let parenDepth = 0;
  let braceDepth = 0;
  let bracketDepth = 0;
  let quote: string | null = null;

  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (quote) {
      current += ch;
      if (ch === quote && inner[i - 1] !== "\\") quote = null;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === "`") {
      quote = ch;
      current += ch;
      continue;
    }
    if (ch === "(") parenDepth++;
    else if (ch === ")") parenDepth--;
    else if (ch === "{") braceDepth++;
    else if (ch === "}") braceDepth--;
    else if (ch === "[") bracketDepth++;
    else if (ch === "]") bracketDepth--;

    if (ch === "," && parenDepth === 0 && braceDepth === 0 && bracketDepth === 0) {
      args.push(current.trim());
      current = "";
    } else {
      current += ch;
    }
  }
  if (current.trim()) args.push(current.trim());
  return args;
}

function isStringLiteral(expr: string): string | null {
  const m = /^(?:f|r|u|b)?(['"`])([\s\S]*)\1$/.exec(expr.trim());
  return m ? m[2] : null;
}

function isPublicKeyPem(literal: string): boolean {
  return (
    /-----BEGIN\s+(?:PUBLIC|RSA PUBLIC|EC PUBLIC|CERTIFICATE)\s+KEY-----/i.test(literal) ||
    /-----BEGIN\s+CERTIFICATE-----/i.test(literal)
  );
}

function extractAssignedLiteral(
  lines: AnalyzedLine[],
  beforeIdx: number,
  ident: string,
): string | null {
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(ident)) return null;
  const escaped = ident.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const assignRe = new RegExp(
    `(?:const|let|var)?\\s*${escaped}\\s*(?::\\s*[^=]+)?=\\s*(['"\`])([^'"\`]*)\\1`,
  );
  const start = Math.max(0, beforeIdx - 25);
  for (let i = beforeIdx; i >= start; i--) {
    const m = assignRe.exec(lines[i].content);
    if (m) return m[2];
  }
  return null;
}

function extractSecretFromArg(
  rawArg: string,
  lines: AnalyzedLine[],
  lineIdx: number,
): string | null {
  let expr = rawArg.trim();
  // Strip Python keyword name e.g. `key="secret"`
  const kw = /^(?:key|secret(?:_or_private_key)?)\s*=\s*([\s\S]+)$/.exec(expr);
  if (kw) expr = kw[1].trim();

  // Strip TypeScript non-null / type assertions (`"abc" as string`, `secret!`)
  const asIndex = expr.lastIndexOf(" as ");
  if (asIndex > 0) {
    const candidateType = expr.slice(asIndex + 4).trim();
    if (/^[A-Za-z0-9_<>\[\]| ]+$/.test(candidateType)) {
      expr = expr.slice(0, asIndex);
    }
  }
  expr = expr.replace(/!+$/, "").trim();

  const literal = isStringLiteral(expr);
  if (literal !== null) {
    return isPublicKeyPem(literal) ? null : literal;
  }

  // Buffer.from("secret")
  const bufMatch = /^Buffer\.from\(\s*(['"`])([^'"`]*)\1/.exec(expr);
  if (bufMatch) {
    return isPublicKeyPem(bufMatch[2]) ? null : bufMatch[2];
  }

  // Local identifier pointing to a string literal constant
  const assigned = extractAssignedLiteral(lines, lineIdx, expr);
  if (assigned !== null && !isPublicKeyPem(assigned)) {
    return assigned;
  }

  return null;
}

function isFunctionBoundary(lineContent: string, isPython: boolean): boolean {
  if (isPython) {
    return /^(?:async\s+)?def\s+\w+\s*\(/.test(lineContent.trimStart());
  }
  return (
    /^(?:export\s+)?(?:default\s+)?(?:async\s+)?function\b/.test(lineContent.trimStart()) ||
    lineContent.trim() === "}"
  );
}

function hasJwtVerificationNearby(
  lines: AnalyzedLine[],
  centerIdx: number,
  isPython: boolean,
  decodedTokenExpr?: string,
): boolean {
  const decodedIdent = decodedTokenExpr?.trim();
  const isSimpleDecodedIdent = Boolean(decodedIdent && /^[A-Za-z_$][\w$]*$/.test(decodedIdent));
  const backStart = Math.max(0, centerIdx - 10);
  const backLines: number[] = [];
  for (let i = centerIdx - 1; i >= backStart; i--) {
    if (isFunctionBoundary(lines[i].content, isPython)) break;
    backLines.push(i);
  }
  const fwdEnd = Math.min(lines.length - 1, centerIdx + 10);
  const fwdLines: number[] = [];
  for (let i = centerIdx + 1; i <= fwdEnd; i++) {
    if (isFunctionBoundary(lines[i].content, isPython)) break;
    fwdLines.push(i);
  }

  for (const i of [centerIdx, ...fwdLines, ...backLines]) {
    const line = lines[i].content;
    if (isPython) {
      const m = /\bjwt\.decode\s*\(/.exec(line);
      if (m) {
        const span = collectCallSpan(lines, i, m.index).text;
        if (
          !/\bverify\s*=\s*False\b/i.test(span) &&
          !/['"]verify_(?:signature|exp)['"]\s*:\s*False\b/i.test(span) &&
          !/['"]none['"]/i.test(span)
        ) {
          return true;
        }
      }
    } else {
      const m = /\bjwt\.verify\s*\(/.exec(line);
      if (m) {
        const span = collectCallSpan(lines, i, m.index).text;
        const verifiedArg = splitTopLevelArgs(span)[0]?.trim();
        const sameTarget =
          !isSimpleDecodedIdent ||
          !verifiedArg ||
          !/^[A-Za-z_$][\w$]*$/.test(verifiedArg) ||
          verifiedArg === decodedIdent;
        if (
          sameTarget &&
          !/\bignoreExpiration\s*:\s*true\b/.test(span) &&
          !/['"]none['"]/i.test(span)
        ) {
          return true;
        }
      }
    }
  }
  return false;
}

/**
 * Scans source text or unified patch for JWT misuse patterns (#2134).
 */
export function scanSourceForJwtMisuse(
  source: string,
  filename: string,
  options: JwtRuleOptions = {},
): JwtRuleFinding[] {
  if (!isSupportedFile(filename) || !source.trim()) return [];

  const isPython = isPythonFile(filename);
  const maxExpirySeconds =
    typeof options.maxExpirySeconds === "number" && options.maxExpirySeconds > 0
      ? options.maxExpirySeconds
      : DEFAULT_JWT_MAX_EXPIRY_SECONDS;

  const lines = extractLines(source);
  const findings: JwtRuleFinding[] = [];
  const emitted = new Set<string>();

  const pushFinding = (finding: JwtRuleFinding, kind: "added" | "context" = "added") => {
    if (kind === "context") return;
    const dedupKey = `${finding.ruleId}:${finding.lineStart}`;
    if (emitted.has(dedupKey)) return;
    emitted.add(dedupKey);
    findings.push(finding);
  };

  for (let idx = 0; idx < lines.length; idx++) {
    const line = lines[idx];
    if (isCommentLine(line.content, isPython)) continue;

    // 1. Check `jwt.<method>(...)` calls (supports single-line and multi-line)
    const callMatch = /\bjwt\.(decode|verify|sign|encode)\s*\(/.exec(line.content);
    if (callMatch) {
      const method = callMatch[1];
      const { text: callText, endLineIdx } = collectCallSpan(lines, idx, callMatch.index);
      const args = splitTopLevelArgs(callText);

      // 1a. Missing verification / unverified decoding
      if (
        !isPython &&
        method === "decode" &&
        !hasJwtVerificationNearby(lines, idx, false, args[0])
      ) {
        pushFinding(
          {
            ruleId: JWT_RULE_IDS.MISSING_VERIFICATION,
            cwe: "CWE-347",
            severity: "CRITICAL",
            type: "Vulnerability",
            fileLocation: filename,
            lineStart: line.number,
            lineEnd: line.number,
            snippet: line.content.trim(),
            description:
              "jwt.decode() reads JWT payloads without verifying the cryptographic signature.",
            oneLineFix:
              "Replace jwt.decode() with jwt.verify(token, process.env.JWT_SECRET!, { algorithms: ['HS256'] }).",
            remediation:
              "Always verify JWT signatures using jwt.verify() with an explicit allowed algorithms list and a secret loaded from environment variables or a secret manager.",
          },
          line.kind,
        );
      }

      if (
        isPython &&
        method === "decode" &&
        (/\bverify\s*=\s*False\b/.test(callText) ||
          /['"]verify_signature['"]\s*:\s*False\b/.test(callText) ||
          /['"]verify_exp['"]\s*:\s*False\b/.test(callText))
      ) {
        const offendingIdx =
          lines
            .slice(idx, endLineIdx + 1)
            .findIndex((l) =>
              /\bverify\s*=\s*False\b|['"]verify_(?:signature|exp)['"]\s*:\s*False\b/.test(
                l.content,
              ),
            ) + idx;
        const targetLine = lines[offendingIdx >= idx ? offendingIdx : idx];
        pushFinding(
          {
            ruleId: JWT_RULE_IDS.MISSING_VERIFICATION,
            cwe: "CWE-347",
            severity: "CRITICAL",
            type: "Vulnerability",
            fileLocation: filename,
            lineStart: targetLine.number,
            lineEnd: targetLine.number,
            snippet: targetLine.content.trim(),
            description:
              "PyJWT jwt.decode() disables signature or expiration verification (verify=False / verify_signature=False / verify_exp=False).",
            oneLineFix:
              "Remove verify=False and verify_signature/verify_exp overrides, and pin algorithms=['HS256'] or ['RS256'].",
            remediation:
              "Verify both the cryptographic signature and token expiration on every PyJWT decode() call using pinned algorithms and secrets loaded from os.environ.",
          },
          targetLine.kind,
        );
      }

      if (!isPython && method === "verify" && /\bignoreExpiration\s*:\s*true\b/.test(callText)) {
        const offendingIdx =
          lines
            .slice(idx, endLineIdx + 1)
            .findIndex((l) => /\bignoreExpiration\s*:\s*true\b/.test(l.content)) + idx;
        const targetLine = lines[offendingIdx >= idx ? offendingIdx : idx];
        pushFinding(
          {
            ruleId: JWT_RULE_IDS.MISSING_VERIFICATION,
            cwe: "CWE-347",
            severity: "CRITICAL",
            type: "Vulnerability",
            fileLocation: filename,
            lineStart: targetLine.number,
            lineEnd: targetLine.number,
            snippet: targetLine.content.trim(),
            description:
              "jwt.verify() sets ignoreExpiration: true, allowing expired JWT tokens to remain accepted indefinitely.",
            oneLineFix:
              "Remove ignoreExpiration: true so expired tokens are rejected automatically.",
            remediation:
              "Do not disable expiration checks in jwt.verify(); enforce short-lived tokens and issue refresh tokens instead.",
          },
          targetLine.kind,
        );
      }

      // 1b. Weak or hardcoded literal secret in sign/verify/encode/decode
      if (args.length >= 2) {
        const secretArg = args[1];
        const literalSecret = extractSecretFromArg(secretArg, lines, idx);
        if (literalSecret !== null) {
          const isShort = literalSecret.length < MIN_RECOMMENDED_SECRET_LENGTH;
          pushFinding(
            {
              ruleId: JWT_RULE_IDS.WEAK_LITERAL_SECRET,
              cwe: "CWE-798",
              severity: "CRITICAL",
              type: "Secret",
              fileLocation: filename,
              lineStart: line.number,
              lineEnd: line.number,
              snippet: line.content.trim(),
              description: isShort
                ? `JWT ${method}() uses a short hardcoded literal secret (${literalSecret.length} chars, below ${MIN_RECOMMENDED_SECRET_LENGTH} chars).`
                : `JWT ${method}() uses a hardcoded literal signing secret in source code.`,
              oneLineFix: isPython
                ? "Load the JWT secret from os.environ['JWT_SECRET'] with at least 32 random bytes."
                : "Load the JWT secret from process.env.JWT_SECRET with at least 32 random bytes.",
              remediation:
                "Never commit literal JWT signing secrets or short weak keys. Store high-entropy secrets (256-bit+) in environment variables or a secret manager.",
            },
            line.kind,
          );
        }
      }

      // 1c. Missing expiration (`tokens that never expire`) on inline payloads/options
      if (!isPython && method === "sign" && args.length >= 2) {
        const payloadArg = args[0].trim();
        const optsArg = args.length >= 3 ? args[2].trim() : null;
        const inlinePayloadWithoutExp =
          payloadArg.startsWith("{") &&
          payloadArg.endsWith("}") &&
          !/['"]?exp['"]?\s*:|\.\.\./.test(payloadArg);
        const missingExpiresInOption =
          optsArg === null ||
          (optsArg.startsWith("{") &&
            optsArg.endsWith("}") &&
            !/\bexpiresIn\s*:|\.\.\./.test(optsArg));
        if (inlinePayloadWithoutExp && missingExpiresInOption) {
          pushFinding(
            {
              ruleId: JWT_RULE_IDS.EXCESSIVE_EXPIRY,
              cwe: "CWE-613",
              severity: "HIGH",
              type: "Misconfig",
              fileLocation: filename,
              lineStart: line.number,
              lineEnd: line.number,
              snippet: line.content.trim(),
              description:
                "jwt.sign() issues a token with no expiration (neither expiresIn nor payload exp claim), creating a token that never expires.",
              oneLineFix: `Add { expiresIn: '15m' } (within ${maxExpirySeconds}s) to jwt.sign().`,
              remediation: `Always set an explicit short expiration (<= ${maxExpirySeconds}s) via expiresIn or the exp claim so compromised tokens expire promptly.`,
            },
            line.kind,
          );
        }
      } else if (isPython && method === "encode" && args.length >= 2) {
        const payloadArg = args[0]
          .trim()
          .replace(/^payload\s*=\s*/, "")
          .trim();
        if (
          payloadArg.startsWith("{") &&
          payloadArg.endsWith("}") &&
          !/['"]exp['"]\s*:|\*\*/.test(payloadArg)
        ) {
          pushFinding(
            {
              ruleId: JWT_RULE_IDS.EXCESSIVE_EXPIRY,
              cwe: "CWE-613",
              severity: "HIGH",
              type: "Misconfig",
              fileLocation: filename,
              lineStart: line.number,
              lineEnd: line.number,
              snippet: line.content.trim(),
              description:
                "jwt.encode() creates a token without an 'exp' claim, producing a JWT that never expires.",
              oneLineFix: `Include an 'exp' claim within ${maxExpirySeconds}s (e.g. datetime.now(timezone.utc) + timedelta(minutes=15)).`,
              remediation: `Include a short-lived 'exp' claim (<= ${maxExpirySeconds}s) on every signed PyJWT payload and rotate refresh tokens separately.`,
            },
            line.kind,
          );
        }
      }
    }

    // 2. Check for "none" algorithm in `algorithms` / `algorithm` / `alg`
    if (
      /\balgorithms\s*[:=]\s*\[[^\]]*['"]none['"]/i.test(line.content) ||
      /\balgorithm\s*[:=]\s*['"]none['"]/i.test(line.content) ||
      /\balg\s*[:=]\s*['"]none['"]/i.test(line.content)
    ) {
      pushFinding(
        {
          ruleId: JWT_RULE_IDS.NONE_ALGORITHM,
          cwe: "CWE-327",
          severity: "CRITICAL",
          type: "Vulnerability",
          fileLocation: filename,
          lineStart: line.number,
          lineEnd: line.number,
          snippet: line.content.trim(),
          description:
            "JWT configuration permits the insecure 'none' algorithm, allowing attackers to forge unsigned tokens.",
          oneLineFix:
            "Pin explicit secure algorithms (e.g. algorithms: ['HS256'] or ['RS256']) and remove 'none'.",
          remediation:
            "Reject unsigned tokens by pinning an explicit allowlist of strong cryptographic algorithms such as RS256, ES256, or HS256.",
        },
        line.kind,
      );
    }

    // 3. Check for excessive or non-expiring JWT lifetimes
    let detectedExpirySeconds: number | null = null;
    if (!isPython) {
      const expiresInMatch = /\bexpiresIn\s*:\s*([^,}\n]+)/.exec(line.content);
      if (expiresInMatch) {
        detectedExpirySeconds = parseJwtDurationSeconds(expiresInMatch[1]);
      } else {
        const expOffsetMatch =
          /['"]?exp['"]?\s*:\s*(?:Math\.floor\(\s*Date\.now\(\)\s*\/\s*1000\s*\)|now|iat)\s*\+\s*(\d+(?:\s*\*\s*\d+)*)/.exec(
            line.content,
          );
        if (expOffsetMatch) {
          detectedExpirySeconds = evalNumericProduct(expOffsetMatch[1]);
        }
      }
    } else {
      if (/['"]?exp['"]?\s*:|\bexp\b/.test(line.content) || /\btimedelta\s*\(/.test(line.content)) {
        const tdMatch = /\btimedelta\s*\(([^)]+)\)/.exec(line.content);
        if (tdMatch) {
          // Only trigger on timedelta inside JWT exp/encode context (within +-6 lines)
          const contextWindow = lines
            .slice(Math.max(0, idx - 6), Math.min(lines.length, idx + 7))
            .map((l) => l.content)
            .join("\n");
          if (/['"]?exp['"]?\s*:|\bjwt\.encode\s*\(/.test(contextWindow)) {
            detectedExpirySeconds = parsePythonTimedeltaSeconds(tdMatch[1]);
          }
        }
        if (detectedExpirySeconds === null) {
          const timeOffsetMatch =
            /['"]exp['"]\s*:\s*(?:int\()?\s*time\.time\(\)\s*\)?\s*\+\s*(\d+(?:\s*\*\s*\d+)*)/.exec(
              line.content,
            );
          if (timeOffsetMatch) {
            detectedExpirySeconds = evalNumericProduct(timeOffsetMatch[1]);
          }
        }
      }
    }

    if (detectedExpirySeconds !== null && detectedExpirySeconds > maxExpirySeconds) {
      const displayDuration = Number.isFinite(detectedExpirySeconds)
        ? `${Math.round(detectedExpirySeconds)}s`
        : "never-expiring";
      pushFinding(
        {
          ruleId: JWT_RULE_IDS.EXCESSIVE_EXPIRY,
          cwe: "CWE-613",
          severity: "HIGH",
          type: "Misconfig",
          fileLocation: filename,
          lineStart: line.number,
          lineEnd: line.number,
          snippet: line.content.trim(),
          description: `JWT expiration (${displayDuration}) exceeds the configured maximum lifetime of ${maxExpirySeconds}s.`,
          oneLineFix: isPython
            ? `Use a shorter expiration within ${maxExpirySeconds}s (e.g. timedelta(minutes=15)).`
            : `Set a shorter expiresIn within ${maxExpirySeconds}s (e.g. expiresIn: '15m').`,
          remediation: `Enforce short JWT lifetimes (<= ${maxExpirySeconds}s) and rotate refresh tokens cleanly so compromised tokens cannot stay valid long-term.`,
        },
        line.kind,
      );
    }
  }

  return findings;
}

/**
 * Runs deterministic JWT misuse rules on a single `FileChange`.
 */
export function scanFileWithJwtRules(
  file: FileChange,
  options: JwtRuleOptions = {},
): ScanFinding[] {
  if (options.enabled === false) return [];

  const disabledSet = new Set(options.disabledRules ?? []);
  if (disabledSet.has("jwt") || disabledSet.has("jwt-rules") || disabledSet.has("jwtRules")) {
    return [];
  }

  const raw = file.patch || file.content;
  if (!raw || !raw.trim()) return [];

  const rawFindings = scanSourceForJwtMisuse(raw, file.filename, options);
  const repositoryId = options.repositoryId || "default-repo";

  return rawFindings
    .filter((f) => !disabledSet.has(f.ruleId))
    .map((finding) => {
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
        confidenceReason: `Deterministic JWT security rule: ${finding.ruleId}`,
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
 * Runs deterministic JWT security rules across all changed files (#2134).
 */
export function runJwtSecurityRules(
  files: FileChange[],
  options: JwtRuleOptions = {},
): ScanFinding[] {
  if (options.enabled === false) return [];

  const disabledSet = new Set(options.disabledRules ?? []);
  if (disabledSet.has("jwt") || disabledSet.has("jwt-rules") || disabledSet.has("jwtRules")) {
    return [];
  }

  const findings: ScanFinding[] = [];
  for (const file of files) {
    findings.push(...scanFileWithJwtRules(file, options));
  }
  return findings;
}

import { analyzeJwtHardening } from "./jwt-hardening";
export { analyzeJwtHardening } from "./jwt-hardening";

export function runJwtHardeningRules(
  files: FileChange[],
  repositoryId?: string,
): ScanFinding[] {
  return analyzeJwtHardening(files, repositoryId);
}
