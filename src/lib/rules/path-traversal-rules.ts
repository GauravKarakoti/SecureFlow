/**
 * Deterministic Path Traversal and Zip Slip Detection Rules (#2133)
 *
 * Detects CWE-22 vulnerabilities across Node.js (JS/TS) and Python:
 * 1. Path Traversal (`SEC_PATH_TRAVERSAL`, CWE-22):
 *    - File system / HTTP file-serving sinks (`readFile`, `readFileSync`, `writeFile`,
 *      `createReadStream`, `open`, `sendFile`, `send_file`, `Path(...).read_text`, etc.)
 *      fed directly or indirectly from request input without normalization and a
 *      base-directory containment check (or `basename()` sanitization).
 * 2. Zip Slip / Unsafe Archive Extraction (`SEC_ZIP_SLIP`, CWE-22):
 *    - Archive extraction sinks (`extractAllTo`, `unzipper.Extract`, `tar.extract`,
 *      `tar.x`, `extractall`, `extract`, `shutil.unpack_archive`) operating on
 *      untrusted/dynamic archive inputs without visible per-entry path validation or safe filter.
 */

import { parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import type { Severity } from "@/lib/severity";

export const PATH_TRAVERSAL_RULE_IDS = {
  PATH_TRAVERSAL: "SEC_PATH_TRAVERSAL",
  ZIP_SLIP: "SEC_ZIP_SLIP",
} as const;

export type PathTraversalRuleId =
  (typeof PATH_TRAVERSAL_RULE_IDS)[keyof typeof PATH_TRAVERSAL_RULE_IDS];

export interface PathTraversalFinding {
  ruleId: PathTraversalRuleId;
  cwe: "CWE-22";
  severity: Severity;
  type: string;
  fileLocation: string;
  lineStart: number;
  lineEnd: number;
  sinkCall: string;
  sourceVariable: string;
  snippet: string;
  description: string;
  oneLineFix: string;
  remediation: string;
}

export interface PathTraversalRuleOptions {
  enabled?: boolean;
  disabledRules?: string[];
  repositoryId?: string;
}

interface AnalyzedLine {
  number: number;
  content: string;
  kind?: "added" | "context";
}

interface SinkSpec {
  name: string;
  regex: RegExp;
}

const CONTEXT_WINDOW_SIZE = 35;

/** File access & serving sinks in Node.js / JS / TS */
const JS_FILE_SINKS: SinkSpec[] = [
  { name: "fs.promises.readFile", regex: /\bfs\s*\.\s*promises\s*\.\s*readFile\s*\(/ },
  { name: "fs.promises.writeFile", regex: /\bfs\s*\.\s*promises\s*\.\s*writeFile\s*\(/ },
  { name: "fs.readFileSync", regex: /\bfs\s*\.\s*readFileSync\s*\(/ },
  { name: "fs.readFile", regex: /\bfs\s*\.\s*readFile\s*\(/ },
  { name: "fs.writeFileSync", regex: /\bfs\s*\.\s*writeFileSync\s*\(/ },
  { name: "fs.writeFile", regex: /\bfs\s*\.\s*writeFile\s*\(/ },
  { name: "fs.createReadStream", regex: /\bfs\s*\.\s*createReadStream\s*\(/ },
  { name: "fs.createWriteStream", regex: /\bfs\s*\.\s*createWriteStream\s*\(/ },
  { name: "fs.openSync", regex: /\bfs\s*\.\s*openSync\s*\(/ },
  { name: "fs.open", regex: /\bfs\s*\.\s*open\s*\(/ },
  { name: "fs.unlinkSync", regex: /\bfs\s*\.\s*unlinkSync\s*\(/ },
  { name: "fs.unlink", regex: /\bfs\s*\.\s*unlink\s*\(/ },
  { name: "fs.statSync", regex: /\bfs\s*\.\s*statSync\s*\(/ },
  { name: "fs.stat", regex: /\bfs\s*\.\s*stat\s*\(/ },
  { name: "fsPromises.readFile", regex: /\bfsPromises\s*\.\s*readFile\s*\(/ },
  { name: "fsPromises.writeFile", regex: /\bfsPromises\s*\.\s*writeFile\s*\(/ },
  { name: "res.sendFile", regex: /\b(?:res|response|reply)\s*\.\s*sendFile\s*\(/ },
  { name: "res.download", regex: /\b(?:res|response|reply)\s*\.\s*download\s*\(/ },
  { name: "readFileSync", regex: /(?:^|[^\w$.])readFileSync\s*\(/ },
  { name: "readFile", regex: /(?:^|[^\w$.])readFile\s*\(/ },
  { name: "writeFileSync", regex: /(?:^|[^\w$.])writeFileSync\s*\(/ },
  { name: "writeFile", regex: /(?:^|[^\w$.])writeFile\s*\(/ },
  { name: "createReadStream", regex: /(?:^|[^\w$.])createReadStream\s*\(/ },
];

/** File access & serving sinks in Python */
const PY_FILE_SINKS: SinkSpec[] = [
  { name: "io.open", regex: /\bio\s*\.\s*open\s*\(/ },
  { name: "open", regex: /(?:^|[^\w.])open\s*\(/ },
  { name: "flask.send_file", regex: /\bflask\s*\.\s*send_file\s*\(/ },
  { name: "send_file", regex: /(?:^|[^\w.])send_file\s*\(/ },
  { name: "FileResponse", regex: /\bFileResponse\s*\(/ },
  { name: "shutil.copyfile", regex: /\bshutil\s*\.\s*copyfile\s*\(/ },
  { name: "shutil.copy", regex: /\bshutil\s*\.\s*copy\s*\(/ },
  { name: "os.remove", regex: /\bos\s*\.\s*remove\s*\(/ },
  { name: "os.unlink", regex: /\bos\s*\.\s*unlink\s*\(/ },
];

/** Archive extraction sinks in JS / TS */
const JS_ARCHIVE_SINKS: SinkSpec[] = [
  { name: "unzipper.Extract", regex: /\bunzipper\s*\.\s*Extract\s*\(/ },
  { name: "unzip.Extract", regex: /\bunzip\s*\.\s*Extract\s*\(/ },
  { name: "extractAllToAsync", regex: /\.\s*extractAllToAsync\s*\(/ },
  { name: "extractAllTo", regex: /\.\s*extractAllTo\s*\(/ },
  { name: "extractEntryTo", regex: /\.\s*extractEntryTo\s*\(/ },
  { name: "tar.extract", regex: /\btar\s*\.\s*extract\s*\(/ },
  { name: "tar.x", regex: /\btar\s*\.\s*x\s*\(/ },
  { name: "unzip", regex: /(?:^|[^\w$.])unzip\s*\(/ },
];

/** Archive extraction sinks in Python */
const PY_ARCHIVE_SINKS: SinkSpec[] = [
  { name: "extractall", regex: /\.\s*extractall\s*\(/ },
  { name: "shutil.unpack_archive", regex: /\bshutil\s*\.\s*unpack_archive\s*\(/ },
];

/** Direct request input expressions */
const JS_DIRECT_INPUT_PATTERNS = [
  /\breq(?:uest)?\s*\.\s*(?:query|params|body|file|files)\b/,
  /\breq(?:uest)?\s*\.\s*param\s*\(/,
  /\bsearchParams\s*\.\s*get\s*\(/,
  /\breq\s*\.\s*nextUrl\b/,
];

const PY_DIRECT_INPUT_PATTERNS = [
  /\brequest\s*\.\s*(?:args|form|values|json|data|files|GET|POST|FILES)\b/,
  /\b(?:request\.)?query_params\b/,
  /\b(?:request\.)?path_params\b/,
];

const PATH_PARAM_NAMES = new Set([
  "file",
  "filename",
  "filepath",
  "file_path",
  "path",
  "doc",
  "document",
  "template",
  "report",
  "name",
  "key",
  "entry",
  "target",
  "upload",
  "archive",
  "archive_path",
  "archivepath",
  "zip_path",
  "zippath",
  "tar_path",
  "tarpath",
]);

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

function isImportLine(line: string): boolean {
  const trimmed = line.trim();
  return (
    trimmed.startsWith("import ") ||
    trimmed.startsWith("from ") ||
    trimmed.startsWith("export {") ||
    trimmed.startsWith("export type") ||
    (trimmed.startsWith("const ") && trimmed.includes("require("))
  );
}

function isFunctionStart(line: string, isPython: boolean): boolean {
  const trimmed = line.trimStart();
  if (isPython) {
    return /^(?:async\s+)?def\s+\w+\s*\(/.test(trimmed);
  }
  return (
    /^(?:export\s+)?(?:default\s+)?(?:async\s+)?function\b/.test(trimmed) ||
    /^(?:app|router)\s*\.\s*(?:get|post|put|patch|delete|all|use)\s*\(/.test(trimmed) ||
    /^(?:export\s+)?const\s+[a-zA-Z_$][\w$]*\s*=\s*(?:async\s*)?\([^)]*\)\s*=>/.test(trimmed)
  );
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
 * Extracts slice of context lines inside the current function scope up to lineIdx.
 */
function getEnclosingFunctionLines(
  lines: AnalyzedLine[],
  lineIdx: number,
  isPython: boolean,
): string[] {
  const minStart = Math.max(0, lineIdx - CONTEXT_WINDOW_SIZE);
  let startIdx = minStart;
  for (let i = lineIdx; i >= minStart; i--) {
    if (isFunctionStart(lines[i].content, isPython)) {
      startIdx = i;
      break;
    }
  }
  return lines.slice(startIdx, lineIdx + 1).map((l) => l.content);
}

function stripOuterParens(expr: string): string {
  let s = expr.trim();
  while (s.startsWith("(") && s.endsWith(")")) {
    s = s.slice(1, -1).trim();
  }
  return s;
}

function isStringLiteralExpr(expr: string, isPython: boolean): boolean {
  const s = stripOuterParens(expr);
  if (!s) return false;
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return true;
  }
  if (!isPython && s.startsWith("`") && s.endsWith("`") && !s.includes("${")) {
    return true;
  }
  return false;
}

/**
 * Checks whether an expression is strictly composed of constant literals or safe built-in dir tokens
 * (e.g. `path.join(__dirname, "config.json")`).
 */
function isConstantPathExpression(expr: string, isPython: boolean): boolean {
  const s = stripOuterParens(expr);
  if (!s) return false;
  if (isStringLiteralExpr(s, isPython)) return true;

  // ALL_CAPS constant identifier (e.g. DEFAULT_CONFIG_PATH)
  if (/^[A-Z][A-Z0-9_]{2,}$/.test(s)) return true;

  // JS: path.join(__dirname, "a", "b") or path.resolve(__dirname, "config.json")
  const pathCall = /^(?:path\s*\.\s*(?:join|resolve)|os\.path\.join|Path)\s*\(([\s\S]*)\)$/.exec(s);
  if (pathCall) {
    const parts = splitTopLevelArgs(pathCall[1]);
    return (
      parts.length > 0 &&
      parts.every((part) => {
        const p = part.trim();
        return (
          p === "__dirname" ||
          p === "__filename" ||
          p === "__file__" ||
          p.startsWith("process.cwd()") ||
          p.startsWith("os.getcwd()") ||
          isStringLiteralExpr(p, isPython) ||
          /^[A-Z][A-Z0-9_]{2,}$/.test(p)
        );
      })
    );
  }

  return false;
}

function splitTopLevelArgs(argBody: string): string[] {
  const args: string[] = [];
  let depth = 0;
  let quote: string | null = null;
  let escape = false;
  let current = "";

  for (let i = 0; i < argBody.length; i++) {
    const ch = argBody[i];
    if (escape) {
      current += ch;
      escape = false;
      continue;
    }
    if (ch === "\\" && quote !== null) {
      current += ch;
      escape = true;
      continue;
    }
    if (quote !== null) {
      current += ch;
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === "`") {
      quote = ch;
      current += ch;
      continue;
    }
    if (ch === "(" || ch === "{" || ch === "[") {
      depth++;
      current += ch;
      continue;
    }
    if (ch === ")" || ch === "}" || ch === "]") {
      if (depth > 0) depth--;
      current += ch;
      continue;
    }
    if (ch === "," && depth === 0) {
      if (current.trim()) args.push(current.trim());
      current = "";
      continue;
    }
    current += ch;
  }
  if (current.trim()) args.push(current.trim());
  return args;
}

function extractFirstCallArg(
  lines: AnalyzedLine[],
  lineIdx: number,
  sinkRegex: RegExp,
): { firstArg: string; allArgs: string[]; fullSnippet: string } | null {
  const firstLine = lines[lineIdx].content;
  const match = sinkRegex.exec(firstLine);
  if (!match) return null;

  const spanText = lines
    .slice(lineIdx, Math.min(lines.length, lineIdx + 12))
    .map((l) => l.content)
    .join("\n");

  const startIdx = match.index + match[0].length;
  let depth = 0;
  let quote: string | null = null;
  let escape = false;
  let inside = "";
  let endParenIdx = spanText.length - 1;

  for (let i = startIdx; i < spanText.length; i++) {
    const ch = spanText[i];
    if (escape) {
      inside += ch;
      escape = false;
      continue;
    }
    if (ch === "\\" && quote !== null) {
      inside += ch;
      escape = true;
      continue;
    }
    if (quote !== null) {
      inside += ch;
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === "`") {
      quote = ch;
      inside += ch;
      continue;
    }
    if (ch === "(" || ch === "{" || ch === "[") {
      depth++;
      inside += ch;
      continue;
    }
    if (ch === ")" || ch === "}" || ch === "]") {
      if (ch === ")" && depth === 0) {
        endParenIdx = i;
        break;
      }
      if (depth > 0) depth--;
      inside += ch;
      continue;
    }
    inside += ch;
  }

  const allArgs = splitTopLevelArgs(inside);
  const firstArg = (allArgs[0] ?? "").replace(/^(?:file|path|filename)\s*=\s*/, "").trim();
  const fullSnippet = spanText.slice(match.index, endParenIdx + 1).trim();
  return { firstArg, allArgs, fullSnippet };
}

/** Checks for path normalization + base-directory containment or basename sanitization */
function hasPathContainmentValidation(
  contextLines: string[],
  isPython: boolean,
  targetExpr?: string,
): boolean {
  const combined = contextLines.join("\n");

  // Direct basename sanitization on the target expression itself
  if (targetExpr && /\b(?:path\.)?basename\s*\(/.test(targetExpr)) {
    return true;
  }

  // Known safe path guard helpers
  if (
    /\b(?:isSafePath|is_safe_path|assertSafePath|validateFilePath|resolveSafePath|safeJoin|safe_join)\s*\(/.test(
      combined,
    )
  ) {
    return true;
  }

  if (isPython) {
    // Basename-sanitized variable assignment inside scope
    if (
      /\bos\.path\.basename\s*\(/.test(combined) &&
      targetExpr &&
      new RegExp(`\\b${escapeRegex(targetExpr)}\\b`).test(combined)
    ) {
      // Only treat basename as protecting the flow if basename was applied in assignment
      const basenameAssigned = contextLines.some((l) =>
        /^\s*[a-zA-Z_]\w*\s*=\s*(?:os\.path\.basename|Path\([^)]+\)\.name)/.test(l),
      );
      if (basenameAssigned) return true;
    }

    const hasNormalize =
      /\bos\.path\.(?:realpath|abspath|normpath)\s*\(/.test(combined) ||
      /\.resolve\s*\(/.test(combined);
    const hasContainment =
      /\.startswith\s*\(/.test(combined) ||
      /\.is_relative_to\s*\(/.test(combined) ||
      /\bos\.path\.commonpath\s*\(/.test(combined) ||
      /\bparents\b/.test(combined);

    if (hasNormalize && hasContainment) {
      return true;
    }
  } else {
    // path.basename(...) applied to input inside the same scope
    const basenameAssigned = contextLines.some((l) =>
      /(?:const|let|var)\s+[a-zA-Z_$][\w$]*\s*=\s*path\.basename\s*\(/.test(l),
    );
    if (basenameAssigned) return true;

    const hasResolve = /\bpath\s*\.\s*(?:resolve|normalize)\s*\(/.test(combined);
    const hasContainment =
      /\.startsWith\s*\(/.test(combined) ||
      /\bpath\s*\.\s*relative\s*\(/.test(combined) ||
      /\bisPathInside\s*\(/.test(combined);

    if (hasResolve && hasContainment) {
      return true;
    }
  }

  // Allowlist membership check (Set.has / Array.includes / Python `in ALLOWED_*`)
  if (
    targetExpr &&
    /^[a-zA-Z_$][\w$]*$/.test(targetExpr.trim()) &&
    (new RegExp(
      `\\b\\w+\\.(?:has|includes)\\s*\\(\\s*${escapeRegex(targetExpr.trim())}\\s*\\)`,
    ).test(combined) ||
      new RegExp(`\\b${escapeRegex(targetExpr.trim())}\\s+(?:not\\s+)?in\\s+[A-Z_]+`).test(
        combined,
      ))
  ) {
    return true;
  }

  return false;
}

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function containsDirectInput(expr: string, isPython: boolean): boolean {
  const patterns = isPython ? PY_DIRECT_INPUT_PATTERNS : JS_DIRECT_INPUT_PATTERNS;
  return patterns.some((p) => p.test(expr));
}

function extractIdentifiers(expr: string): string[] {
  const ids = new Set<string>();
  const matches = expr.match(/\b[a-zA-Z_$][a-zA-Z0-9_$]*\b/g) ?? [];
  const ignored = new Set([
    "path",
    "join",
    "resolve",
    "os",
    "Path",
    "fs",
    "Buffer",
    "String",
    "req",
    "request",
    "process",
    "cwd",
    "environ",
    "env",
    "__dirname",
    "__filename",
    "BASE_DIR",
    "UPLOAD_DIR",
    "ROOT_DIR",
  ]);
  for (const m of matches) {
    if (!ignored.has(m) && !/^[A-Z][A-Z0-9_]{2,}$/.test(m)) {
      ids.add(m);
    }
  }
  return Array.from(ids);
}

/**
 * Traces whether an expression inside the enclosing function is derived from user request input
 * or untrusted parameter inputs.
 */
function traceTaintedSource(
  argExpr: string,
  contextLines: string[],
  isPython: boolean,
): { tainted: boolean; likelySource: string } {
  const trimmedArg = argExpr.trim();
  if (!trimmedArg || isConstantPathExpression(trimmedArg, isPython)) {
    return { tainted: false, likelySource: "" };
  }

  if (containsDirectInput(trimmedArg, isPython)) {
    return { tainted: true, likelySource: trimmedArg };
  }

  // Forward-collect all request-derived variables inside the enclosing function
  const taintedVars = new Map<string, string>(); // varName -> root source description
  const validatedVars = new Set<string>();

  for (const rawLine of contextLines) {
    const trimmed = rawLine.trim();
    if (isCommentLine(trimmed, isPython)) continue;

    if (isPython) {
      // Function parameters with path-like names or framework annotations
      const defMatch = /^(?:async\s+)?def\s+\w+\s*\(([^)]*)\)/.exec(trimmed);
      if (defMatch) {
        const params = defMatch[1]
          .split(",")
          .map((p) => p.trim().split(":")[0].split("=")[0].replace(/^\*+/, "").trim());
        for (const p of params) {
          if (p && p !== "self" && p !== "cls" && PATH_PARAM_NAMES.has(p.toLowerCase())) {
            taintedVars.set(p, p);
          }
        }
        continue;
      }

      const assignMatch = /^([a-zA-Z_]\w*)\s*=\s*(.+)$/.exec(trimmed);
      if (assignMatch) {
        const lhs = assignMatch[1];
        const rhs = assignMatch[2].trim();
        if (isConstantPathExpression(rhs, true)) {
          taintedVars.delete(lhs);
          validatedVars.add(lhs);
          continue;
        }
        if (/\bos\.path\.basename\s*\(/.test(rhs) || /\.name\b/.test(rhs)) {
          validatedVars.add(lhs);
          taintedVars.delete(lhs);
          continue;
        }
        if (containsDirectInput(rhs, true)) {
          taintedVars.set(lhs, rhs);
          validatedVars.delete(lhs);
          continue;
        }
        for (const [tv, src] of taintedVars.entries()) {
          if (new RegExp(`\\b${escapeRegex(tv)}\\b`).test(rhs)) {
            taintedVars.set(lhs, src);
            validatedVars.delete(lhs);
            break;
          }
        }
      }
    } else {
      // Express / Node / Fastify / Next.js handler parameter or assignment
      const destrMatch = /(?:const|let|var)\s*\{([^}]+)\}\s*=\s*(.+?);?$/.exec(trimmed);
      if (destrMatch && containsDirectInput(destrMatch[2], false)) {
        const fields = destrMatch[1]
          .split(",")
          .map((f) => f.split(":").pop()!.split("=")[0].trim());
        for (const f of fields) {
          if (/^[a-zA-Z_$][\w$]*$/.test(f)) {
            taintedVars.set(f, `${destrMatch[2].trim()}.${f}`);
          }
        }
        continue;
      }

      const assignMatch = /^(?:const|let|var)\s+([a-zA-Z_$][\w$]*)\s*=\s*(.+?);?$/.exec(trimmed);
      if (assignMatch) {
        const lhs = assignMatch[1];
        const rhs = assignMatch[2].trim();
        if (isConstantPathExpression(rhs, false)) {
          taintedVars.delete(lhs);
          validatedVars.add(lhs);
          continue;
        }
        if (/\bpath\.basename\s*\(/.test(rhs)) {
          validatedVars.add(lhs);
          taintedVars.delete(lhs);
          continue;
        }
        if (containsDirectInput(rhs, false)) {
          taintedVars.set(lhs, rhs);
          validatedVars.delete(lhs);
          continue;
        }
        for (const [tv, src] of taintedVars.entries()) {
          if (new RegExp(`\\b${escapeRegex(tv)}\\b`).test(rhs)) {
            taintedVars.set(lhs, src);
            validatedVars.delete(lhs);
            break;
          }
        }
      }
    }
  }

  // Check if any identifier in argExpr is tainted (and not cleared as constant/validated)
  const exprIds = extractIdentifiers(trimmedArg);
  for (const id of exprIds) {
    if (validatedVars.has(id)) continue;
    const src = taintedVars.get(id);
    if (src) {
      return { tainted: true, likelySource: src };
    }
  }

  return { tainted: false, likelySource: "" };
}

/**
 * Checks whether an archive extraction sink operates on an untrusted / non-constant archive
 * without visible entry path validation or safe extraction filter.
 */
function hasArchivePathValidation(
  contextLines: string[],
  fullLine: string,
  allArgs: string[],
  isPython: boolean,
): boolean {
  const combined = contextLines.join("\n");

  if (isPython) {
    // Python 3.12+ PEP 706 filter="data" or filter="tar"
    if (/\bfilter\s*=\s*['"](?:data|tar)['"]/.test(fullLine)) {
      return true;
    }
    const argStr = allArgs.join(", ");
    if (/\bfilter\s*=\s*['"](?:data|tar)['"]/.test(argStr)) {
      return true;
    }

    // Manual path validation over archive members prior to extract/extractall
    const hasNorm =
      /\bos\.path\.(?:realpath|abspath)\s*\(/.test(combined) || /\.resolve\s*\(/.test(combined);
    const hasCheck =
      /\.startswith\s*\(/.test(combined) ||
      /\.is_relative_to\s*\(/.test(combined) ||
      /\bos\.path\.commonpath\s*\(/.test(combined) ||
      /['"]\.\.['"]\s+in\b/.test(combined);
    if (hasNorm && hasCheck) {
      return true;
    }
  } else {
    // node-tar `filter:` / `onentry:` or manual `startsWith` + `path.resolve` validation
    if (/\bfilter\s*:/.test(fullLine) || /\bonentry\s*:/.test(fullLine)) {
      return true;
    }
    const hasResolve = /\bpath\s*\.\s*(?:resolve|normalize)\s*\(/.test(combined);
    const hasCheck =
      /\.startsWith\s*\(/.test(combined) ||
      /\bpath\s*\.\s*relative\s*\(/.test(combined) ||
      /\bstartsWith\s*\(\s*['"]\.\./.test(combined);
    if (hasResolve && hasCheck) {
      return true;
    }
  }

  return false;
}

function findArchiveVariableInLine(lineText: string, sinkName: string): string {
  // Handle `<archiveObj>.extractall(...)` / `<zip>.extractAllTo(...)` / `tar.extract({ file: archivePath })`
  const recvMatch = new RegExp(
    `([a-zA-Z_$][\\w$.]*)\\s*\\.\\s*${escapeRegex(sinkName.replace(/^\./, ""))}\\s*\\(`,
  ).exec(lineText);
  if (recvMatch && recvMatch[1]) {
    return recvMatch[1];
  }
  const fileOpt = /\bfile\s*:\s*([^,}]+)/.exec(lineText);
  if (fileOpt && fileOpt[1]) {
    return fileOpt[1].trim();
  }
  return "archive";
}

function hasConstantArchiveOrigin(
  archiveVar: string,
  contextLines: string[],
  isPython: boolean,
): boolean {
  if (isConstantPathExpression(archiveVar, isPython)) return true;
  const baseName = archiveVar.split(".")[0];
  for (const line of contextLines) {
    const m = isPython
      ? new RegExp(
          `^\\s*${escapeRegex(baseName)}\\s*=\\s*(?:zipfile\\.ZipFile|tarfile\\.open)\\s*\\(([^,)]+)`,
        ).exec(line) ||
        new RegExp(
          `^\\s*with\\s+(?:zipfile\\.ZipFile|tarfile\\.open)\\s*\\(([^,)]+)[^\\n]*\\)\\s+as\\s+${escapeRegex(baseName)}\\b`,
        ).exec(line)
      : new RegExp(
          `(?:const|let|var)\\s+${escapeRegex(baseName)}\\s*=\\s*(?:new\\s+AdmZip|fs\\.createReadStream)\\s*\\(([^,)]+)`,
        ).exec(line);
    if (m && isConstantPathExpression(m[1], isPython)) {
      return true;
    }
  }
  return false;
}

/**
 * Scans source code or unified patch text for path traversal and zip slip vulnerabilities (#2133).
 */
export function scanSourceForPathTraversal(
  sourceOrPatch: string,
  filename: string,
): PathTraversalFinding[] {
  const isPython = isPythonFile(filename);
  const isJsOrTs = isJsLikeFile(filename);
  if (!sourceOrPatch || (!isPython && !isJsOrTs)) return [];

  const lines = extractLines(sourceOrPatch);
  const findings: PathTraversalFinding[] = [];
  const emitted = new Set<string>();

  const fileSinks = isPython ? PY_FILE_SINKS : JS_FILE_SINKS;
  const archiveSinks = isPython ? PY_ARCHIVE_SINKS : JS_ARCHIVE_SINKS;

  const pushFinding = (f: PathTraversalFinding) => {
    const key = `${f.ruleId}:${f.lineStart}`;
    if (emitted.has(key)) return;
    emitted.add(key);
    findings.push(f);
  };

  for (let idx = 0; idx < lines.length; idx++) {
    const item = lines[idx];
    if (item.kind && item.kind !== "added") continue;

    const lineText = item.content;
    if (isCommentLine(lineText, isPython) || isImportLine(lineText)) continue;

    const contextLines = getEnclosingFunctionLines(lines, idx, isPython);

    // 1. Check archive extraction sinks (Zip Slip)
    let matchedArchive = false;
    for (const sink of archiveSinks) {
      const callInfo = extractFirstCallArg(lines, idx, sink.regex);
      if (!callInfo) continue;

      // For `tar.extract` / `tar.x` / `shutil.unpack_archive` / `unzipper.Extract` / `unzip`, skip constant-only origins
      const receiverSearchText = `${lineText}\n${callInfo.fullSnippet}`;
      const receiverOrArg =
        sink.name === "extractAllTo" ||
        sink.name === "extractAllToAsync" ||
        sink.name === "extractEntryTo" ||
        sink.name === "extractall"
          ? findArchiveVariableInLine(receiverSearchText, sink.name)
          : sink.name === "tar.extract" || sink.name === "tar.x"
            ? findArchiveVariableInLine(receiverSearchText, sink.name)
            : callInfo.firstArg || findArchiveVariableInLine(receiverSearchText, sink.name);

      if (hasConstantArchiveOrigin(receiverOrArg, contextLines, isPython)) {
        matchedArchive = true;
        break;
      }

      if (
        hasArchivePathValidation(contextLines, callInfo.fullSnippet, callInfo.allArgs, isPython)
      ) {
        matchedArchive = true;
        break;
      }

      pushFinding({
        ruleId: PATH_TRAVERSAL_RULE_IDS.ZIP_SLIP,
        cwe: "CWE-22",
        severity: "CRITICAL",
        type: "Zip Slip",
        fileLocation: filename,
        lineStart: item.number,
        lineEnd: item.number,
        sinkCall: sink.name,
        sourceVariable: receiverOrArg,
        snippet: lineText.trim(),
        description: `Unsafe archive extraction (Zip Slip) detected at line ${item.number}. Sink '${sink.name}' extracts untrusted archive '${receiverOrArg}' without validating entry paths stay within the target directory.`,
        oneLineFix: isPython
          ? "Validate each member's resolved path against the destination directory with os.path.realpath() + os.path.commonpath() (or pass filter='data' to tarfile.extractall)."
          : "Resolve each entry destination with path.resolve(baseDir, entryPath) and reject any entry whose resolved path does not start with path.resolve(baseDir) + path.sep.",
        remediation:
          "Never extract archive entries without verifying each entry path resolves strictly inside the destination base directory; reject '..' traversal segments, leading slashes, and malicious symlinks.",
      });
      matchedArchive = true;
      break;
    }
    if (matchedArchive) continue;

    // Also catch Python Path(tainted).read_text()/read_bytes()/write_text()/open()
    if (isPython) {
      const pathlibMatch =
        /\bPath\s*\(([^)]+)\)\s*\.\s*(read_text|read_bytes|write_text|write_bytes|open)\s*\(/.exec(
          lineText,
        );
      if (pathlibMatch) {
        const pathArg = pathlibMatch[1].trim();
        const sinkName = `Path.${pathlibMatch[2]}`;
        const { tainted, likelySource } = traceTaintedSource(pathArg, contextLines, true);
        if (tainted && !hasPathContainmentValidation(contextLines, true, pathArg)) {
          pushFinding({
            ruleId: PATH_TRAVERSAL_RULE_IDS.PATH_TRAVERSAL,
            cwe: "CWE-22",
            severity: "HIGH",
            type: "Path Traversal",
            fileLocation: filename,
            lineStart: item.number,
            lineEnd: item.number,
            sinkCall: sinkName,
            sourceVariable: likelySource,
            snippet: lineText.trim(),
            description: `Path traversal detected at line ${item.number}. Sink '${sinkName}' accesses a path built from untrusted input '${likelySource}' without normalization or base-directory containment verification.`,
            oneLineFix:
              "Resolve the path with Path(BASE_DIR, name).resolve() and verify resolved.is_relative_to(BASE_DIR.resolve()) before opening.",
            remediation:
              "Normalize user-supplied file paths with os.path.realpath() or Path.resolve() and verify containment under an explicit base directory before filesystem access.",
          });
          continue;
        }
      }
    }

    // 2. Check file access / HTTP file-serving sinks (Path Traversal)
    for (const sink of fileSinks) {
      const callInfo = extractFirstCallArg(lines, idx, sink.regex);
      if (!callInfo || !callInfo.firstArg) continue;

      const { firstArg } = callInfo;
      const { tainted, likelySource } = traceTaintedSource(firstArg, contextLines, isPython);
      if (!tainted) break;

      if (hasPathContainmentValidation(contextLines, isPython, firstArg)) {
        break;
      }

      pushFinding({
        ruleId: PATH_TRAVERSAL_RULE_IDS.PATH_TRAVERSAL,
        cwe: "CWE-22",
        severity: "HIGH",
        type: "Path Traversal",
        fileLocation: filename,
        lineStart: item.number,
        lineEnd: item.number,
        sinkCall: sink.name,
        sourceVariable: likelySource,
        snippet: lineText.trim(),
        description: `Path traversal detected at line ${item.number}. Sink '${sink.name}' accesses a path built from untrusted input '${likelySource}' without normalization or base-directory containment verification.`,
        oneLineFix: isPython
          ? "Resolve the path with os.path.realpath(os.path.join(BASE_DIR, input)) and verify it stays under os.path.realpath(BASE_DIR) using os.path.commonpath()."
          : "Resolve the path with path.resolve(BASE_DIR, input) and verify it starts with path.resolve(BASE_DIR) + path.sep before reading or serving.",
        remediation:
          "Normalize untrusted path inputs with path.resolve() / os.path.realpath(), enforce a strict base-directory containment check or allowlist, and strip directory components with basename() when only filenames are expected.",
      });
      break;
    }
  }

  return findings;
}

/**
 * Runs path traversal and zip slip rules on a single `FileChange`.
 */
export function scanFileWithPathTraversalRules(
  file: FileChange,
  options: PathTraversalRuleOptions = {},
): ScanFinding[] {
  if (options.enabled === false) return [];

  const disabledSet = new Set(options.disabledRules ?? []);
  if (
    disabledSet.has("path-traversal") ||
    disabledSet.has("pathTraversal") ||
    disabledSet.has("pathTraversalRules") ||
    disabledSet.has("zip-slip") ||
    disabledSet.has("zipSlip")
  ) {
    return [];
  }

  const raw = file.patch || file.content;
  if (!raw || !raw.trim()) return [];

  const rawFindings = scanSourceForPathTraversal(raw, file.filename);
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
        confidenceReason: `Deterministic path traversal rule: ${finding.ruleId}`,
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
 * Runs deterministic path traversal and zip slip rules across all changed files (#2133).
 */
export function runPathTraversalRules(
  files: FileChange[],
  options: PathTraversalRuleOptions = {},
): ScanFinding[] {
  if (options.enabled === false) return [];

  const disabledSet = new Set(options.disabledRules ?? []);
  if (
    disabledSet.has("path-traversal") ||
    disabledSet.has("pathTraversal") ||
    disabledSet.has("pathTraversalRules") ||
    disabledSet.has("zip-slip") ||
    disabledSet.has("zipSlip")
  ) {
    return [];
  }

  const findings: ScanFinding[] = [];
  for (const file of files) {
    findings.push(...scanFileWithPathTraversalRules(file, options));
  }
  return findings;
}

import { analyzePathTraversalHardening } from "./path-traversal-hardening";
export { analyzePathTraversalHardening } from "./path-traversal-hardening";

export function runPathTraversalHardeningRules(
  files: FileChange[],
  repositoryId?: string,
): ScanFinding[] {
  return analyzePathTraversalHardening(files, repositoryId);
}
