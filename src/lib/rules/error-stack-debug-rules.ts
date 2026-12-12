/**
 * Deterministic Error Stack Trace and Debug Mode Exposure Security Rules (#2164)
 *
 * Detects:
 * 1. Stack trace leakage in HTTP responses (CWE-209, CWE-497):
 *    - JS/TS: res.send(err.stack), res.json({ stack: err.stack }), reply.send(err.stack), etc.
 *    - Python: jsonify(trace=traceback.format_exc()), Response(traceback.format_exc()), etc.
 * 2. Raw exception objects / messages leaking internal error details to client (CWE-209):
 *    - JS/TS: res.send(err), res.json(err), res.json({ error: err }), reply.send(error)
 *    - Python: jsonify({"error": str(e)}), jsonify(error=e), HTTPException(detail=str(e))
 * 3. Raw database error exposure in HTTP responses (CWE-209):
 *    - err.sqlMessage, err.originalError, error.driverError, pgError, cursor.messages
 * 4. Production debug mode enabled outside test/dev files (CWE-489):
 *    - Python: app.run(debug=True), DEBUG = True, DEBUG: bool = True
 *    - JS/TS: app.set('env', 'development'), debug: true in server configs
 *
 * Excludes test files (*.test.*, *.spec.*, test_*.py, tests/, etc.) and development scripts.
 * Permits server-side logging (console.error(err.stack), logger.error(err), logging.exception(e))
 * as long as the error details/stack trace are not returned in the client response.
 * Recommends logging details server-side and returning a generic error message with an error ID.
 */

import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import { parseUnifiedPatch } from "@/lib/armor/diff";
import type { Severity } from "@/lib/severity";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";

export const ERROR_STACK_DEBUG_RULE_IDS = {
  STACK_TRACE_EXPOSURE: "SEC_ERROR_STACK_EXPOSURE",
  EXCEPTION_OBJECT_EXPOSURE: "SEC_ERROR_EXCEPTION_EXPOSURE",
  DATABASE_ERROR_EXPOSURE: "SEC_ERROR_DB_EXPOSURE",
  PRODUCTION_DEBUG_MODE: "SEC_DEBUG_MODE_ENABLED",
} as const;

export type ErrorStackDebugRuleId =
  (typeof ERROR_STACK_DEBUG_RULE_IDS)[keyof typeof ERROR_STACK_DEBUG_RULE_IDS];

export interface ErrorStackDebugRuleFinding {
  ruleId: ErrorStackDebugRuleId;
  cwe: "CWE-209" | "CWE-497" | "CWE-489";
  severity: Severity;
  type: string;
  fileLocation: string;
  lineStart: number;
  lineEnd: number;
  snippet: string;
  description: string;
  oneLineFix: string;
  remediation: string;
}

export interface ErrorStackDebugRuleOptions {
  enabled?: boolean;
  disabledRules?: string[];
  repositoryId?: string;
}

interface AnalyzedLine {
  number: number;
  content: string;
  kind?: "added" | "context";
}

/** Check if file is a test file or obvious development script */
export function isTestOrDevelopmentFile(filename: string): boolean {
  const normalized = filename.replace(/\\/g, "/").toLowerCase();
  const base = normalized.split("/").pop() || "";

  // Test directories or paths
  if (
    normalized.includes("/tests/") ||
    normalized.includes("/test/") ||
    normalized.includes("/__tests__/") ||
    normalized.includes("/fixtures/") ||
    normalized.includes("/spec/") ||
    normalized.includes("/specs/") ||
    normalized.startsWith("tests/") ||
    normalized.startsWith("test/") ||
    normalized.startsWith("fixtures/")
  ) {
    return true;
  }

  // Test file names
  if (
    base.includes(".test.") ||
    base.includes(".spec.") ||
    base.startsWith("test_") ||
    base.endsWith("_test.py") ||
    base === "conftest.py" ||
    base === "setup_test.py"
  ) {
    return true;
  }

  // Dev scripts & build configs
  if (
    normalized.includes("/scripts/") ||
    normalized.startsWith("scripts/") ||
    base.startsWith("webpack.") ||
    base.startsWith("vite.config.") ||
    base.startsWith("vitest.config.") ||
    base.startsWith("jest.config.") ||
    base.startsWith("rollup.config.") ||
    base === "dev-server.ts" ||
    base === "dev-server.js" ||
    base === "manage.py"
  ) {
    return true;
  }

  return false;
}

function isCommentLine(line: string, isPython: boolean): boolean {
  const trimmed = line.trim();
  if (!trimmed) return true;
  if (isPython) {
    return trimmed.startsWith("#");
  }
  return trimmed.startsWith("//") || trimmed.startsWith("/*") || trimmed.startsWith("*");
}

/**
 * Checks whether an analyzed line (and surrounding context) indicates purely server-side logging.
 * Pure logging lines (e.g. `logger.error("fail", { stack: err.stack })`) should NOT be flagged.
 */
function isServerSideLogging(line: string): boolean {
  const trimmed = line.trim();
  return (
    /^(?:logger|console|log|logging|req\.log|request\.log)\.(?:error|warn|info|debug|trace|exception)\b/.test(
      trimmed,
    ) ||
    /^(?:winston|pino|bunyan|log)\b/.test(trimmed) ||
    /^traceback\.print_exc\(/.test(trimmed)
  );
}

/**
 * Scans lines for Error Stack, Exception Object, Database Error Exposure, and Debug Mode.
 */
export function scanLinesForErrorStackAndDebug(
  lines: AnalyzedLine[],
  filename: string,
): ErrorStackDebugRuleFinding[] {
  if (isTestOrDevelopmentFile(filename)) {
    return [];
  }

  const ext = filename.toLowerCase();
  const isPython = ext.endsWith(".py");
  const isJsOrTs =
    ext.endsWith(".js") ||
    ext.endsWith(".ts") ||
    ext.endsWith(".jsx") ||
    ext.endsWith(".tsx") ||
    ext.endsWith(".mjs") ||
    ext.endsWith(".cjs");

  if (!isPython && !isJsOrTs) {
    return [];
  }

  const findings: ErrorStackDebugRuleFinding[] = [];

  for (let i = 0; i < lines.length; i++) {
    const item = lines[i];
    if (item.kind && item.kind !== "added") {
      continue;
    }

    const line = item.content;
    if (isCommentLine(line, isPython)) {
      continue;
    }

    // Skip pure server-side logging statements
    if (isServerSideLogging(line)) {
      continue;
    }

    // ─── 1. Stack Trace Leakage (CWE-209 / CWE-497) ───────────────────────────
    // Python patterns:
    // traceback.format_exc(), traceback.format_stack(), traceback.format_exception()
    // inside return / Response / jsonify / HttpResponse / render / HTTPException
    if (isPython) {
      const hasTraceback = /traceback\.(?:format_exc|format_stack|format_exception)\s*\(/.test(
        line,
      );

      if (hasTraceback) {
        // If it's directly in return/response or returning formatted traceback
        findings.push({
          ruleId: ERROR_STACK_DEBUG_RULE_IDS.STACK_TRACE_EXPOSURE,
          cwe: "CWE-209",
          severity: "HIGH",
          type: "Error Handling / Stack Trace Exposure",
          fileLocation: filename,
          lineStart: item.number,
          lineEnd: item.number,
          snippet: line.trim(),
          description:
            "HTTP response exposes stack trace or traceback information to the client via `traceback.format_exc()`. This leaks internal file paths, code structure, and runtime details to potential attackers.",
          oneLineFix:
            "Log the traceback server-side using logger.exception() and return a generic error message with an incident/error ID.",
          remediation:
            "Log the detailed traceback on the server:\n  logger.exception('Request failed', extra={'error_id': error_id})\nAnd return an opaque error response to the client:\n  return jsonify({'message': 'An unexpected error occurred', 'error_id': error_id}), 500",
        });
        continue;
      }
    }

    // JS/TS patterns:
    // .stack returned in res.send(err.stack), res.json({ stack: err.stack }), reply.send(err.stack), Next.js Response.json({ stack: err.stack })
    if (isJsOrTs) {
      const exposesStackProperty =
        /(?:\berr|\berror|\be)\.stack\b/.test(line) ||
        /\bstack\s*:\s*(?:\berr|\berror|\be)\.stack\b/.test(line) ||
        /\bstack\s*:\s*(?:\berr|\berror|\be)\b/.test(line);

      const isHttpResponseCall =
        /\b(?:res|response|reply)\.(?:status\s*\(\d+\)\s*\.)?(?:send|json|write|end)\s*\(/.test(
          line,
        ) ||
        /\bNextResponse\.json\s*\(/.test(line) ||
        /\bResponse\.json\s*\(/.test(line) ||
        /\breturn\s+(?:res|response|reply)\b/.test(line) ||
        /\breturn\s*\{[^}]*stack\s*:/i.test(line);

      if (exposesStackProperty && isHttpResponseCall) {
        findings.push({
          ruleId: ERROR_STACK_DEBUG_RULE_IDS.STACK_TRACE_EXPOSURE,
          cwe: "CWE-209",
          severity: "HIGH",
          type: "Error Handling / Stack Trace Exposure",
          fileLocation: filename,
          lineStart: item.number,
          lineEnd: item.number,
          snippet: line.trim(),
          description:
            "HTTP response directly exposes `err.stack` or stack trace details to the client. This reveals framework internals, absolute file paths, and database schema info.",
          oneLineFix:
            "Log err.stack server-side using logger.error() and return a generic error message with an error ID.",
          remediation:
            "Replace client-facing stack traces with server-side logging:\n  logger.error('Unhandled error', { errorId, error: err });\n  return res.status(500).json({ error: 'Internal Server Error', errorId });",
        });
        continue;
      }
    }

    // ─── 2. Raw Exception Object / Error Message Exposure (CWE-209) ─────────
    // JS/TS: res.status(500).send(err), res.json(err), res.json({ error: err }), reply.send(err)
    if (isJsOrTs) {
      const sendsRawErrObject =
        /\b(?:res|response|reply)\.(?:status\s*\(\d+\)\s*\.)?(?:send|json)\s*\(\s*(?:err|error|e)\s*\)/.test(
          line,
        ) ||
        /\b(?:res|response|reply)\.(?:status\s*\(\d+\)\s*\.)?(?:send|json)\s*\(\s*\{[^}]*\b(?:error|err|details)\s*:\s*(?:err|error|e)\s*\}\s*\)/.test(
          line,
        ) ||
        /\bNextResponse\.json\s*\(\s*(?:err|error|e)\s*(?:,[^)]+)?\)/.test(line) ||
        /\bNextResponse\.json\s*\(\s*\{[^}]*\b(?:error|err|details)\s*:\s*(?:err|error|e)\s*\}\s*(?:,[^)]+)?\)/.test(
          line,
        );

      if (sendsRawErrObject) {
        findings.push({
          ruleId: ERROR_STACK_DEBUG_RULE_IDS.EXCEPTION_OBJECT_EXPOSURE,
          cwe: "CWE-209",
          severity: "MEDIUM",
          type: "Error Handling / Exception Object Exposure",
          fileLocation: filename,
          lineStart: item.number,
          lineEnd: item.number,
          snippet: line.trim(),
          description:
            "Raw exception object is sent directly to the client in an HTTP response. Unchecked exception objects can leak operational metadata, internal messages, and environment properties.",
          oneLineFix:
            "Log the raw exception server-side and send a sanitized user-facing error message with an error ID.",
          remediation:
            "Log details server-side and return sanitized payload:\n  logger.error('Request failed', { errorId, error: err });\n  res.status(500).json({ message: 'Internal Server Error', errorId });",
        });
        continue;
      }
    }

    // Python: returning str(e) or exception object in jsonify / Response / HTTPException
    if (isPython) {
      const sendsPyException =
        /\bjsonify\s*\(\s*[^)]*(?:error|message|detail)\s*=\s*(?:str\s*\(\s*[a-zA-Z0-9_]*e(?:rr)?\s*\)|[a-zA-Z0-9_]*e(?:rr)?\b)/i.test(
          line,
        ) ||
        /\bjsonify\s*\(\s*\{\s*['"][^'"]*['"]\s*:\s*str\s*\(\s*[a-zA-Z0-9_]*e(?:rr)?\s*\)\s*\}\s*\)/i.test(
          line,
        ) ||
        /\bHTTPException\s*\([^)]*detail\s*=\s*str\s*\(\s*[a-zA-Z0-9_]*e(?:rr)?\s*\)/i.test(line) ||
        /\bResponse\s*\(\s*str\s*\(\s*[a-zA-Z0-9_]*e(?:rr)?\s*\)/i.test(line);

      if (sendsPyException) {
        findings.push({
          ruleId: ERROR_STACK_DEBUG_RULE_IDS.EXCEPTION_OBJECT_EXPOSURE,
          cwe: "CWE-209",
          severity: "MEDIUM",
          type: "Error Handling / Exception Object Exposure",
          fileLocation: filename,
          lineStart: item.number,
          lineEnd: item.number,
          snippet: line.trim(),
          description:
            "Exception string `str(e)` or raw error object is passed to client response. This can expose backend implementation details or exception hierarchies.",
          oneLineFix:
            "Log the exception server-side and return a generic error message with an error ID.",
          remediation:
            "Log the exception with details:\n  logger.exception('Operation failed', extra={'error_id': error_id})\nReturn generic message:\n  return jsonify({'error': 'An unexpected error occurred', 'error_id': error_id}), 500",
        });
        continue;
      }
    }

    // ─── 3. Raw Database Error Exposure (CWE-209) ───────────────────────────
    // JS/TS & Python database driver error leaks (err.sqlMessage, err.driverError, pg_error, etc.)
    const exposesDbError =
      /(?:\b[a-zA-Z0-9_]*err(?:or)?|\be)\.(?:sqlMessage|driverError|originalError|sql|query|nativeError)\b/i.test(
        line,
      ) || /\b(?:pg_error|database_error|db_error|cursor\.messages)\b/i.test(line);

    const isClientResponse =
      /\b(?:res|response|reply)\.(?:status\s*\(\d+\)\s*\.)?(?:send|json)\s*\(/i.test(line) ||
      /\bjsonify\s*\(/i.test(line) ||
      /\bNextResponse\.json\s*\(/i.test(line) ||
      /\bHTTPException\s*\(/i.test(line) ||
      /\breturn\s+\{.*error/i.test(line);

    if (exposesDbError && isClientResponse) {
      findings.push({
        ruleId: ERROR_STACK_DEBUG_RULE_IDS.DATABASE_ERROR_EXPOSURE,
        cwe: "CWE-209",
        severity: "HIGH",
        type: "Error Handling / Database Error Exposure",
        fileLocation: filename,
        lineStart: item.number,
        lineEnd: item.number,
        snippet: line.trim(),
        description:
          "Raw database query error or SQL message is returned in the HTTP response. This leaks database structure, column names, or SQL syntax to clients.",
        oneLineFix:
          "Log database errors server-side and return a generic failure message with an error ID.",
        remediation:
          "Log full query error server-side and return an opaque message:\n  logger.error('Database query failed', { errorId, error: err });\n  return res.status(500).json({ error: 'Database operation failed', errorId });",
      });
      continue;
    }

    // ─── 4. Production Debug Mode Enabled (CWE-489) ─────────────────────────
    // Python:
    // app.run(..., debug=True), app.config['DEBUG'] = True, DEBUG = True
    if (isPython) {
      const isFlaskDebugRun = /\bapp\.run\s*\([^)]*\bdebug\s*=\s*True/i.test(line);
      const isFlaskDebugConfig =
        /\b(?:app|application)\.config\s*\[\s*['"]DEBUG['"]\s*\]\s*=\s*True/i.test(line) ||
        /\b(?:app|application)\.debug\s*=\s*True/i.test(line);
      const isDjangoDebugSetting =
        /^\s*DEBUG\s*(?::\s*bool\s*)?=\s*True\b/.test(line) ||
        /^\s*DEBUG\s*=\s*os\.(?:environ|getenv)\b.*default\s*=\s*True/i.test(line);

      if (isFlaskDebugRun || isFlaskDebugConfig || isDjangoDebugSetting) {
        findings.push({
          ruleId: ERROR_STACK_DEBUG_RULE_IDS.PRODUCTION_DEBUG_MODE,
          cwe: "CWE-489",
          severity: "HIGH",
          type: "Configuration / Debug Mode Enabled",
          fileLocation: filename,
          lineStart: item.number,
          lineEnd: item.number,
          snippet: line.trim(),
          description:
            "Debug mode is explicitly enabled (`DEBUG = True` or `app.run(debug=True)`). Running with debug mode active in production gives attackers interactive debuggers (e.g. Werkzeug console) and detailed crash stack traces.",
          oneLineFix:
            "Disable debug mode or gate it strictly behind an environment variable that defaults to False.",
          remediation:
            "Ensure debug mode is disabled by default:\n  DEBUG = os.getenv('DJANGO_DEBUG', 'False').lower() in ('true', '1', 't')\nOr in Flask:\n  app.run(debug=os.getenv('FLASK_DEBUG', 'false').lower() == 'true')",
        });
        continue;
      }
    }

    // JS/TS:
    // app.set('env', 'development') or debug: true in server listen
    if (isJsOrTs) {
      const isJsDebugFlag =
        /\bapp\.set\s*\(\s*['"]env['"]\s*,\s*['"]development['"]\s*\)/i.test(line) ||
        /\b(?:express|fastify|koa)\s*\(\s*\{[^}]*\bdebug\s*:\s*true\b/i.test(line);

      if (isJsDebugFlag) {
        findings.push({
          ruleId: ERROR_STACK_DEBUG_RULE_IDS.PRODUCTION_DEBUG_MODE,
          cwe: "CWE-489",
          severity: "HIGH",
          type: "Configuration / Debug Mode Enabled",
          fileLocation: filename,
          lineStart: item.number,
          lineEnd: item.number,
          snippet: line.trim(),
          description:
            "Development debug mode is hardcoded in application configuration. This exposes verbose stack traces and development endpoints in production environments.",
          oneLineFix:
            "Ensure application environment and debug flags are loaded from environment variables defaulting to production.",
          remediation:
            "Do not hardcode development mode:\n  const isDev = process.env.NODE_ENV === 'development';",
        });
        continue;
      }
    }
  }

  return findings;
}

/**
 * Scans a source string for Error Stack, Exception Object, and Debug Mode exposure.
 */
export function scanSourceForErrorStackAndDebug(
  source: string,
  filename: string,
): ErrorStackDebugRuleFinding[] {
  const lines = source.split(/\r?\n/).map((content, idx) => ({
    number: idx + 1,
    content,
    kind: "added" as const,
  }));
  return scanLinesForErrorStackAndDebug(lines, filename);
}

/**
 * Scans a single FileChange for Error Stack & Debug Exposure (#2164).
 */
export function scanFileWithErrorStackDebugRules(
  file: FileChange,
  options: ErrorStackDebugRuleOptions = {},
): ScanFinding[] {
  if (options.enabled === false) return [];

  const disabledSet = new Set(options.disabledRules ?? []);
  if (
    disabledSet.has("error-stack") ||
    disabledSet.has("errorStack") ||
    disabledSet.has("error-exposure") ||
    disabledSet.has("errorExposure") ||
    disabledSet.has("errorStackDebug") ||
    disabledSet.has("errorStackDebugRules")
  ) {
    return [];
  }

  if (isTestOrDevelopmentFile(file.filename)) {
    return [];
  }

  const raw = file.patch || file.content;
  if (!raw || !raw.trim()) return [];

  let analyzedLines: AnalyzedLine[] = [];
  if (file.patch && file.patch.includes("@@")) {
    const parsed = parseUnifiedPatch(file.patch);
    analyzedLines = parsed.lines.map((l) => ({
      number: l.number,
      content: l.content,
      kind: l.kind,
    }));
  } else {
    analyzedLines = raw.split(/\r?\n/).map((content, idx) => ({
      number: idx + 1,
      content,
      kind: "added",
    }));
  }

  const rawFindings = scanLinesForErrorStackAndDebug(analyzedLines, file.filename);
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
        confidenceReason: `Deterministic error stack/debug exposure security rule: ${finding.ruleId}`,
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

import {
  analyzeErrorStackPatch,
  runErrorStackHardeningRules,
} from "./error-stack-hardening";

export { analyzeErrorStackPatch, runErrorStackHardeningRules };

/**
 * Runs deterministic Error Stack & Debug Exposure security rules across all changed files (#2164).
 */
export function runErrorStackDebugRules(
  files: FileChange[],
  options: ErrorStackDebugRuleOptions = {},
): ScanFinding[] {
  if (options.enabled === false) return [];

  const disabledSet = new Set(options.disabledRules ?? []);
  if (
    disabledSet.has("error-stack") ||
    disabledSet.has("errorStack") ||
    disabledSet.has("error-exposure") ||
    disabledSet.has("errorExposure") ||
    disabledSet.has("errorStackDebug") ||
    disabledSet.has("errorStackDebugRules")
  ) {
    return [];
  }

  const findings: ScanFinding[] = [];
  for (const file of files) {
    findings.push(...scanFileWithErrorStackDebugRules(file, options));
  }

  const covered = new Set(
    findings.map((f) => `${f.fileLocation ?? f.file ?? ""}:${f.lineStart ?? f.line ?? 0}`),
  );
  const hardening = runErrorStackHardeningRules(files, options.repositoryId).filter(
    (f) => !covered.has(`${f.fileLocation ?? ""}:${f.lineStart ?? 0}`),
  );
  findings.push(...hardening);

  return findings;
}
