import fs from "node:fs";
import path from "node:path";
import { parseUnifiedPatch, addedLines } from "./diff";
import { maskIngressFileContent } from "./secret-masking";
import { sanitizeDiffPromptInput } from "./prompt-injection-guard";
import {
  resolveHelperContextDepth,
  resolveHelperContextMaxTokens,
} from "@/lib/scanner/detection-limits";
import type { FileChange } from "./scanner";

const JS_TS_EXTENSIONS = [".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"] as const;

const JS_TS_EXT_SET = new Set<string>(JS_TS_EXTENSIONS);

const INDEX_CANDIDATES = [
  "index.ts",
  "index.tsx",
  "index.mts",
  "index.js",
  "index.jsx",
  "index.mjs",
  "index.cjs",
] as const;

const IGNORED_CALLEE_NAMES = new Set([
  "if",
  "for",
  "while",
  "switch",
  "catch",
  "return",
  "throw",
  "typeof",
  "await",
  "import",
  "require",
  "new",
  "delete",
  "void",
  "yield",
  "super",
  "console",
  "Math",
  "JSON",
  "Object",
  "Array",
  "String",
  "Number",
  "Boolean",
  "Promise",
  "Error",
  "TypeError",
  "Date",
  "RegExp",
  "Set",
  "Map",
  "WeakMap",
  "WeakSet",
  "Buffer",
  "URL",
  "URLSearchParams",
  "parseInt",
  "parseFloat",
  "isNaN",
  "isFinite",
  "encodeURIComponent",
  "decodeURIComponent",
  "setTimeout",
  "setInterval",
  "clearTimeout",
  "clearInterval",
  "describe",
  "it",
  "test",
  "expect",
]);

export interface ParsedFunctionDefinition {
  symbolName: string;
  filename: string;
  startLine: number;
  endLine: number;
  params: string[];
  code: string;
  truncated: boolean;
}

export interface RelativeImportBinding {
  localName: string;
  importedName: string;
  specifier: string;
  resolvedFile: string | null;
  isNamespace: boolean;
}

export interface HelperCallSite {
  callerFile: string;
  callerLine: number;
  callerCode: string;
  calledIdentifier: string;
  argText: string;
}

export interface ResolvedHelperDefinition {
  symbolName: string;
  filename: string;
  startLine: number;
  endLine: number;
  params: string[];
  code: string;
  redactedCode: string;
  depth: number;
  truncated: boolean;
  calledFrom: HelperCallSite[];
}

export interface HelperContextResolutionResult {
  definitions: ResolvedHelperDefinition[];
  formattedContext: string;
  estimatedTokens: number;
  truncatedByBudget: boolean;
}

export interface HelperContextOptions {
  /** Maximum call/import depth to follow (0 disables resolution). Default: 2. */
  depth?: number;
  /** Maximum estimated tokens for all appended helper definitions for a changed file. */
  maxTokens?: number;
  /** Maximum character budget (defaults to maxTokens * 4). */
  maxChars?: number;
  /** Maximum number of helper definitions attached per changed file. Default: 6. */
  maxDefinitions?: number;
  /** Maximum lines included from a single helper function. Default: 35. */
  maxLinesPerDefinition?: number;
  /** Optional map of additional non-changed repository files keyed by normalized repo path. */
  relatedFiles?: Readonly<Record<string, string>>;
  /** Optional callback to load sibling files by normalized repo path. */
  resolveFileContent?: (repoPath: string) => string | null | undefined;
  /** Optional root directory on disk for reading relative imports cleanly (bounded to root). */
  workspaceRoot?: string;
}

export function isJsTsFilename(filename: string): boolean {
  const lower = filename.toLowerCase();
  return JS_TS_EXTENSIONS.some((ext) => lower.endsWith(ext));
}

export function normalizeRepoFilePath(filePath: string): string {
  return path.posix.normalize(filePath.replace(/\\/g, "/")).replace(/^\.\//, "");
}

function estimateTokens(text: string): number {
  if (!text) return 0;
  return Math.ceil(text.length / 4);
}

function maskAndRedactHelperText(raw: string): string {
  const masked = maskIngressFileContent(raw);
  return sanitizeDiffPromptInput(masked).sanitized;
}

/**
 * Resolves a relative JS/TS import specifier from `importerFile` against available paths
 * or an optional bounded workspace root.
 */
export function resolveRelativeModulePath(
  importerFile: string,
  specifier: string,
  hasFile: (candidatePath: string) => boolean,
): string | null {
  const trimmedSpec = specifier.trim();
  if (!trimmedSpec.startsWith("./") && !trimmedSpec.startsWith("../")) {
    return null;
  }

  const normalizedImporter = normalizeRepoFilePath(importerFile);
  const importerDir = path.posix.dirname(normalizedImporter);
  const joined = path.posix.normalize(
    importerDir === "." ? trimmedSpec : `${importerDir}/${trimmedSpec}`,
  );

  // Prevent directory traversal escaping repository root.
  if (!joined || joined === ".." || joined.startsWith("../") || path.posix.isAbsolute(joined)) {
    return null;
  }

  const candidates: string[] = [];
  const ext = path.posix.extname(joined).toLowerCase();

  if (ext && JS_TS_EXT_SET.has(ext)) {
    candidates.push(joined);
    // ESM TypeScript imports often use `.js`/`.mjs`/`.cjs` extension referring to `.ts`/`.tsx`
    const stem = joined.slice(0, -ext.length);
    if (ext === ".js" || ext === ".jsx") {
      candidates.push(`${stem}.ts`, `${stem}.tsx`);
    } else if (ext === ".mjs") {
      candidates.push(`${stem}.mts`, `${stem}.ts`);
    } else if (ext === ".cjs") {
      candidates.push(`${stem}.cts`, `${stem}.ts`);
    }
  } else {
    candidates.push(joined);
    for (const candidateExt of JS_TS_EXTENSIONS) {
      candidates.push(`${joined}${candidateExt}`);
    }
    for (const indexFile of INDEX_CANDIDATES) {
      candidates.push(`${joined}/${indexFile}`);
    }
  }

  for (const candidate of candidates) {
    const clean = normalizeRepoFilePath(candidate);
    if (clean.startsWith("../")) continue;
    if (hasFile(clean)) {
      return clean;
    }
  }

  return null;
}

/**
 * Parses ES module and CommonJS relative imports from a JS/TS source text.
 */
export function parseRelativeImports(
  source: string,
  importerFile: string,
  hasFile: (candidatePath: string) => boolean,
): RelativeImportBinding[] {
  const bindings: RelativeImportBinding[] = [];
  if (!source) return bindings;

  // Named / default / namespace ES imports: `import ... from "./rel"`
  const esImportRegex =
    /^\s*import\s+(?!type\b)(?:([A-Za-z_$][\w$]*)\s*,?\s*)?(?:\*\s+as\s+([A-Za-z_$][\w$]*)\s*)?(?:\{([^}]+)\}\s*)?from\s*["'](\.[^"']+)["']/gm;

  for (const match of source.matchAll(esImportRegex)) {
    const defaultIdent = match[1];
    const namespaceIdent = match[2];
    const namedList = match[3];
    const specifier = match[4];
    if (!specifier) continue;
    const resolvedFile = resolveRelativeModulePath(importerFile, specifier, hasFile);

    if (defaultIdent) {
      bindings.push({
        localName: defaultIdent,
        importedName: "default",
        specifier,
        resolvedFile,
        isNamespace: false,
      });
    }
    if (namespaceIdent) {
      bindings.push({
        localName: namespaceIdent,
        importedName: "*",
        specifier,
        resolvedFile,
        isNamespace: true,
      });
    }
    if (namedList) {
      for (const part of namedList.split(",")) {
        const clean = part.replace(/^\s*type\s+/, "").trim();
        if (!clean) continue;
        const aliasMatch = clean.match(/^([A-Za-z_$][\w$]*)\s+as\s+([A-Za-z_$][\w$]*)$/);
        if (aliasMatch) {
          bindings.push({
            localName: aliasMatch[2]!,
            importedName: aliasMatch[1]!,
            specifier,
            resolvedFile,
            isNamespace: false,
          });
        } else if (/^[A-Za-z_$][\w$]*$/.test(clean)) {
          bindings.push({
            localName: clean,
            importedName: clean,
            specifier,
            resolvedFile,
            isNamespace: false,
          });
        }
      }
    }
  }

  // CommonJS `const { a, b: c } = require("./rel")` or `const mod = require("./rel")`
  const cjsRegex =
    /^\s*(?:const|let|var)\s+(?:\{([^}]+)\}|([A-Za-z_$][\w$]*))\s*=\s*require\s*\(\s*["'](\.[^"']+)["']\s*\)/gm;

  for (const match of source.matchAll(cjsRegex)) {
    const destructured = match[1];
    const ident = match[2];
    const specifier = match[3];
    if (!specifier) continue;
    const resolvedFile = resolveRelativeModulePath(importerFile, specifier, hasFile);

    if (ident) {
      bindings.push({
        localName: ident,
        importedName: "*",
        specifier,
        resolvedFile,
        isNamespace: true,
      });
    }
    if (destructured) {
      for (const part of destructured.split(",")) {
        const clean = part.trim();
        if (!clean) continue;
        const aliasMatch = clean.match(/^([A-Za-z_$][\w$]*)\s*:\s*([A-Za-z_$][\w$]*)$/);
        if (aliasMatch) {
          bindings.push({
            localName: aliasMatch[2]!,
            importedName: aliasMatch[1]!,
            specifier,
            resolvedFile,
            isNamespace: false,
          });
        } else if (/^[A-Za-z_$][\w$]*$/.test(clean)) {
          bindings.push({
            localName: clean,
            importedName: clean,
            specifier,
            resolvedFile,
            isNamespace: false,
          });
        }
      }
    }
  }

  return bindings;
}

function splitParamsList(rawParams: string): string[] {
  if (!rawParams.trim()) return [];
  const params: string[] = [];
  let depth = 0;
  let current = "";

  for (let i = 0; i < rawParams.length; i++) {
    const ch = rawParams[i]!;
    if (ch === "(" || ch === "{" || ch === "[" || ch === "<") depth++;
    else if (ch === ")" || ch === "}" || ch === "]" || ch === ">") depth = Math.max(0, depth - 1);

    if (ch === "," && depth === 0) {
      const cleaned = cleanParamName(current);
      if (cleaned) params.push(cleaned);
      current = "";
    } else {
      current += ch;
    }
  }
  const last = cleanParamName(current);
  if (last) params.push(last);
  return params;
}

function cleanParamName(raw: string): string {
  const withoutRest = raw.trim().replace(/^\.{3}/, "");
  const nameMatch = withoutRest.match(/^([A-Za-z_$][\w$]*)/);
  return nameMatch ? nameMatch[1]! : "";
}

/**
 * Finds the matching closing brace index `{ ... }` starting from `openBraceIdx`,
 * skipping string/template literals and JS/TS comments.
 */
function findBalancedBlockEnd(source: string, openBraceIdx: number, maxScanChars = 12_000): number {
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  let inLineComment = false;
  let inBlockComment = false;

  const limit = Math.min(source.length, openBraceIdx + maxScanChars);

  for (let i = openBraceIdx; i < limit; i++) {
    const ch = source[i]!;
    const next = source[i + 1] ?? "";
    const prev = source[i - 1] ?? "";

    if (inLineComment) {
      if (ch === "\n" || ch === "\r") inLineComment = false;
      continue;
    }
    if (inBlockComment) {
      if (ch === "*" && next === "/") {
        inBlockComment = false;
        i++;
      }
      continue;
    }
    if (inSingle) {
      if (ch === "'" && prev !== "\\") inSingle = false;
      continue;
    }
    if (inDouble) {
      if (ch === '"' && prev !== "\\") inDouble = false;
      continue;
    }
    if (inTemplate) {
      if (ch === "`" && prev !== "\\") inTemplate = false;
      continue;
    }

    if (ch === "/" && next === "/") {
      inLineComment = true;
      i++;
      continue;
    }
    if (ch === "/" && next === "*") {
      inBlockComment = true;
      i++;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      continue;
    }
    if (ch === "`") {
      inTemplate = true;
      continue;
    }

    if (ch === "{") {
      depth++;
    } else if (ch === "}") {
      depth--;
      if (depth === 0) {
        return i;
      }
    }
  }

  return Math.min(source.length - 1, limit - 1);
}

/**
 * Extracts named function and arrow-function helper definitions from a JS/TS file
 * without returning unrelated whole-file contents.
 */
export function extractFunctionDefinitions(
  source: string,
  filename: string,
  maxLinesPerDefinition: number = 35,
): ParsedFunctionDefinition[] {
  if (!source) return [];

  const defs: ParsedFunctionDefinition[] = [];
  const lines: string[] = [];
  const lineOffsetStarts: number[] = [0];
  let lineStart = 0;
  for (let i = 0; i < source.length; i++) {
    const ch = source[i];
    if (ch === "\r") {
      lines.push(source.slice(lineStart, i));
      if (source[i + 1] === "\n") {
        i++;
      }
      lineStart = i + 1;
      lineOffsetStarts.push(lineStart);
    } else if (ch === "\n") {
      lines.push(source.slice(lineStart, i));
      lineStart = i + 1;
      lineOffsetStarts.push(lineStart);
    }
  }
  lines.push(source.slice(lineStart));

  const lineNumberAt = (charIndex: number): number => {
    let low = 0;
    let high = lineOffsetStarts.length - 1;
    while (low <= high) {
      const mid = (low + high) >> 1;
      if (lineOffsetStarts[mid]! <= charIndex) {
        low = mid + 1;
      } else {
        high = mid - 1;
      }
    }
    return Math.max(1, high + 1);
  };

  const declRegex =
    /(?:^|\r\n|\r|\n)[ \t]*(?:export\s+(?:default\s+)?)?(?:(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)[^{;\r\n]*\{|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=\r\n]+)?=\s*(?:async\s*)?(?:\(([^)]*)\)|([A-Za-z_$][\w$]*))\s*=>\s*\{?|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?function(?:\s+[A-Za-z_$][\w$]*)?\s*\(([^)]*)\)[^{;\r\n]*\{|(?:module\.)?exports\.([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:\(([^)]*)\)|function\s*\(([^)]*)\))\s*(?:=>)?\s*\{?)/g;

  const seenStartLines = new Set<number>();

  for (const match of source.matchAll(declRegex)) {
    const matchIndex = match.index ?? 0;
    const rawSnippetStart =
      source[matchIndex] === "\r"
        ? source[matchIndex + 1] === "\n"
          ? matchIndex + 2
          : matchIndex + 1
        : source[matchIndex] === "\n"
          ? matchIndex + 1
          : matchIndex;
    const startLine = lineNumberAt(rawSnippetStart);
    if (seenStartLines.has(startLine)) continue;

    const symbolName = match[1] ?? match[3] ?? match[6] ?? match[8] ?? "";
    if (!symbolName) continue;

    const rawParams = match[2] ?? match[4] ?? match[5] ?? match[7] ?? match[9] ?? match[10] ?? "";
    const params = splitParamsList(rawParams);

    const matchedText = match[0];
    const endsWithOpenBrace = matchedText.trimEnd().endsWith("{");

    let endLine = startLine;
    let truncated = false;

    if (endsWithOpenBrace) {
      const openBraceIdx = matchIndex + matchedText.lastIndexOf("{");
      const closeBraceIdx = findBalancedBlockEnd(source, openBraceIdx);
      endLine = lineNumberAt(closeBraceIdx);
    } else {
      // Single-expression arrow function; scan up to semicolon or blank line
      let scanLineIdx = startLine - 1;
      while (scanLineIdx < lines.length - 1) {
        const currentLineText = lines[scanLineIdx] ?? "";
        if (currentLineText.trimEnd().endsWith(";") || currentLineText.trim() === "") {
          break;
        }
        scanLineIdx++;
        if (scanLineIdx - (startLine - 1) >= 6) break;
      }
      endLine = scanLineIdx + 1;
    }

    if (endLine - startLine + 1 > maxLinesPerDefinition) {
      endLine = startLine + maxLinesPerDefinition - 1;
      truncated = true;
    }

    const bodyLines = lines.slice(startLine - 1, endLine);
    const code = truncated
      ? `${bodyLines.join("\n")}\n// ...[HELPER CONTEXT TRUNCATED]`
      : bodyLines.join("\n");

    seenStartLines.add(startLine);
    defs.push({
      symbolName,
      filename: normalizeRepoFilePath(filename),
      startLine,
      endLine,
      params,
      code,
      truncated,
    });
  }

  return defs;
}

/**
 * Extracts function/method calls with their argument substring from one JS/TS code line.
 */
export function extractCallsFromLine(
  lineText: string,
): Array<{ callee: string; qualifier: string | null; argText: string }> {
  const calls: Array<{ callee: string; qualifier: string | null; argText: string }> = [];
  if (!lineText) return calls;

  // Strip trailing comments outside strings
  const stripped = lineText.replace(/\/\/.*$/, "");
  const callStartRegex = /(?:([A-Za-z_$][\w$]*)\s*\.\s*)?([A-Za-z_$][\w$]*)\s*\(/g;

  for (const match of stripped.matchAll(callStartRegex)) {
    const qualifier = match[1] ?? null;
    const callee = match[2] ?? "";
    if (!callee || IGNORED_CALLEE_NAMES.has(callee)) continue;

    // Skip function declaration headers themselves
    const idx = match.index ?? 0;
    const before = stripped.slice(0, idx).trimEnd();
    if (/\bfunction\s*$/.test(before) || (/\basync\s*$/.test(before) && !qualifier)) {
      continue;
    }

    const parenStart = idx + match[0].length - 1;
    let depth = 0;
    let argEnd = stripped.length - 1;
    for (let i = parenStart; i < stripped.length; i++) {
      const ch = stripped[i]!;
      if (ch === "(") depth++;
      else if (ch === ")") {
        depth--;
        if (depth === 0) {
          argEnd = i;
          break;
        }
      }
    }

    const argText = stripped.slice(parenStart + 1, argEnd).trim();
    calls.push({ callee, qualifier, argText });
  }

  return calls;
}

function buildSourceLookup(
  files: readonly FileChange[],
  options: HelperContextOptions,
): {
  hasFile: (repoPath: string) => boolean;
  readFile: (repoPath: string) => string | null;
} {
  const memoryMap = new Map<string, string>();

  if (options.relatedFiles) {
    for (const [key, content] of Object.entries(options.relatedFiles)) {
      if (typeof content === "string") {
        memoryMap.set(normalizeRepoFilePath(key), content);
      }
    }
  }

  for (const file of files) {
    const norm = normalizeRepoFilePath(file.filename);
    if (typeof file.content === "string" && file.content.length > 0) {
      memoryMap.set(norm, file.content);
    }
  }

  const diskCache = new Map<string, string | null>();
  const resolvedRoot = options.workspaceRoot ? path.resolve(options.workspaceRoot) : null;

  const readFile = (repoPath: string): string | null => {
    const norm = normalizeRepoFilePath(repoPath);
    if (memoryMap.has(norm)) return memoryMap.get(norm)!;
    if (diskCache.has(norm)) return diskCache.get(norm)!;

    if (options.resolveFileContent) {
      const supplied = options.resolveFileContent(norm);
      if (typeof supplied === "string") {
        diskCache.set(norm, supplied);
        return supplied;
      }
    }

    if (resolvedRoot && !norm.startsWith("..")) {
      try {
        const absTarget = path.resolve(resolvedRoot, norm);
        if (
          absTarget.startsWith(resolvedRoot + path.sep) &&
          fs.existsSync(absTarget) &&
          fs.statSync(absTarget).isFile()
        ) {
          const stat = fs.statSync(absTarget);
          if (stat.size <= 200_000) {
            const text = fs.readFileSync(absTarget, "utf8");
            diskCache.set(norm, text);
            return text;
          }
        }
      } catch {
        // Non-fatal fallback
      }
    }

    diskCache.set(norm, null);
    return null;
  };

  const hasFile = (repoPath: string): boolean => readFile(repoPath) !== null;
  return { hasFile, readFile };
}

/**
 * Formats resolved helper definitions strictly marked as `[UNCHANGED CONTEXT]`
 * while honoring the caller's token and character budget.
 */
export function formatHelperContextSection(
  definitions: readonly ResolvedHelperDefinition[],
  options?: { maxTokens?: number; maxChars?: number },
): { formattedContext: string; estimatedTokens: number; truncatedByBudget: boolean } {
  if (definitions.length === 0) {
    return { formattedContext: "", estimatedTokens: 0, truncatedByBudget: false };
  }

  const maxTokens = resolveHelperContextMaxTokens(options?.maxTokens);
  const maxChars = options?.maxChars ?? maxTokens * 4;

  const header =
    "// [UNCHANGED CONTEXT] Referenced helper definitions (read-only context; report findings only on modified diff lines)";
  const sections: string[] = [header];
  let currentLength = header.length;
  let truncatedByBudget = false;

  for (const def of definitions) {
    const defHeader = `// [UNCHANGED CONTEXT] Helper: ${def.symbolName} (depth=${def.depth}, ${def.filename}:${def.startLine}-${def.endLine})`;
    const bodyLines = def.redactedCode
      .split(/\r?\n/)
      .map((line, idx) => {
        const ln = def.startLine + idx;
        return `[UNCHANGED CONTEXT] ${String(ln).padStart(4, " ")} | ${line}`;
      })
      .join("\n");

    const block = `${defHeader}\n${bodyLines}`;
    const candidateLen = currentLength + 1 + block.length;

    if (candidateLen > maxChars || estimateTokens(sections.join("\n") + "\n" + block) > maxTokens) {
      truncatedByBudget = true;
      break;
    }

    sections.push(block);
    currentLength = candidateLen;
  }

  if (sections.length === 1) {
    return { formattedContext: "", estimatedTokens: 0, truncatedByBudget: true };
  }

  const formattedContext = sections.join("\n");
  return {
    formattedContext,
    estimatedTokens: estimateTokens(formattedContext),
    truncatedByBudget,
  };
}

/**
 * Builds a bounded map of relative imports and named helper definitions called
 * by the changed lines of `targetFile`, traversing up to `options.depth`.
 */
export function resolveHelperContextForFile(
  targetFile: FileChange,
  allFiles: readonly FileChange[],
  options: HelperContextOptions = {},
): HelperContextResolutionResult {
  if (!isJsTsFilename(targetFile.filename) || !targetFile.patch) {
    return {
      definitions: [],
      formattedContext: "",
      estimatedTokens: 0,
      truncatedByBudget: false,
    };
  }

  const maxDepth = resolveHelperContextDepth(options.depth);
  if (maxDepth === 0) {
    return {
      definitions: [],
      formattedContext: "",
      estimatedTokens: 0,
      truncatedByBudget: false,
    };
  }

  const maxTokens = resolveHelperContextMaxTokens(options.maxTokens);
  const maxChars = options.maxChars ?? maxTokens * 4;
  const maxDefinitions = options.maxDefinitions ?? 6;
  const maxLinesPerDefinition = options.maxLinesPerDefinition ?? 35;

  const { hasFile, readFile } = buildSourceLookup(allFiles, options);
  const targetNorm = normalizeRepoFilePath(targetFile.filename);
  const fallbackPatchSource = targetFile.patch
    .split(/\r?\n/)
    .filter(
      (l) =>
        !l.startsWith("---") &&
        !l.startsWith("+++") &&
        !l.startsWith("@@") &&
        !l.startsWith("diff ") &&
        !l.startsWith("index ") &&
        !l.startsWith("-"),
    )
    .map((l) => (l.startsWith("+") || l.startsWith(" ") ? l.slice(1) : l))
    .join("\n");
  const targetSource = targetFile.content ?? readFile(targetNorm) ?? fallbackPatchSource;

  const parsedPatch = targetFile.patch.includes("@@") ? parseUnifiedPatch(targetFile.patch) : null;
  const changed = parsedPatch
    ? addedLines(parsedPatch)
    : targetFile.patch
        .split(/\r?\n/)
        .filter((l) => l.startsWith("+") && !l.startsWith("+++"))
        .map((l, idx) => ({ number: idx + 1, content: l.slice(1) }));

  if (changed.length === 0) {
    return {
      definitions: [],
      formattedContext: "",
      estimatedTokens: 0,
      truncatedByBudget: false,
    };
  }

  const fileDefsCache = new Map<string, ParsedFunctionDefinition[]>();
  const fileImportsCache = new Map<string, RelativeImportBinding[]>();

  const getFileDefs = (repoPath: string): ParsedFunctionDefinition[] => {
    const norm = normalizeRepoFilePath(repoPath);
    if (!fileDefsCache.has(norm)) {
      const src = norm === targetNorm ? targetSource : readFile(norm);
      fileDefsCache.set(
        norm,
        src ? extractFunctionDefinitions(src, norm, maxLinesPerDefinition) : [],
      );
    }
    return fileDefsCache.get(norm)!;
  };

  const getFileImports = (repoPath: string): RelativeImportBinding[] => {
    const norm = normalizeRepoFilePath(repoPath);
    if (!fileImportsCache.has(norm)) {
      const src = norm === targetNorm ? targetSource : readFile(norm);
      fileImportsCache.set(norm, src ? parseRelativeImports(src, norm, hasFile) : []);
    }
    return fileImportsCache.get(norm)!;
  };

  // Seed BFS queue with helper calls found directly on changed lines of targetFile
  interface QueueNode {
    file: string;
    symbolName: string;
    depth: number;
    callSite: HelperCallSite;
  }

  const resolveCallTargetsInFile = (
    callerFile: string,
    call: { callee: string; qualifier: string | null; argText: string },
    callerLine: number,
    callerCode: string,
    depth: number,
  ): QueueNode[] => {
    const results: QueueNode[] = [];
    const imports = getFileImports(callerFile);

    if (call.qualifier) {
      const nsBinding = imports.find((b) => b.isNamespace && b.localName === call.qualifier);
      if (nsBinding?.resolvedFile) {
        results.push({
          file: nsBinding.resolvedFile,
          symbolName: call.callee,
          depth,
          callSite: {
            callerFile,
            callerLine,
            callerCode,
            calledIdentifier: `${call.qualifier}.${call.callee}`,
            argText: call.argText,
          },
        });
      }
      return results;
    }

    const importBinding = imports.find((b) => !b.isNamespace && b.localName === call.callee);
    if (importBinding?.resolvedFile) {
      const resolvedSym =
        importBinding.importedName === "default" ? call.callee : importBinding.importedName;
      results.push({
        file: importBinding.resolvedFile,
        symbolName: resolvedSym,
        depth,
        callSite: {
          callerFile,
          callerLine,
          callerCode,
          calledIdentifier: call.callee,
          argText: call.argText,
        },
      });
      return results;
    }

    // Same-file helper function definition outside the diff hunk
    results.push({
      file: callerFile,
      symbolName: call.callee,
      depth,
      callSite: {
        callerFile,
        callerLine,
        callerCode,
        calledIdentifier: call.callee,
        argText: call.argText,
      },
    });
    return results;
  };

  const queue: QueueNode[] = [];
  for (const line of changed) {
    const calls = extractCallsFromLine(line.content);
    for (const call of calls) {
      queue.push(...resolveCallTargetsInFile(targetNorm, call, line.number, line.content, 1));
    }
  }

  const visited = new Map<string, ResolvedHelperDefinition>();
  const orderedDefs: ResolvedHelperDefinition[] = [];
  let usedTokens = 40; // Reserve budget for section header
  let truncatedByBudget = false;

  while (queue.length > 0) {
    const item = queue.shift()!;
    if (item.depth > maxDepth) continue;

    const defs = getFileDefs(item.file);
    const matched = defs.find(
      (d) =>
        d.symbolName === item.symbolName ||
        (item.file !== targetNorm && defs.length === 1 && item.symbolName === "default"),
    );
    if (!matched) continue;

    const key = `${matched.filename}::${matched.symbolName}`;
    const existing = visited.get(key);
    if (existing) {
      existing.calledFrom.push(item.callSite);
      continue;
    }

    if (orderedDefs.length >= maxDefinitions) {
      truncatedByBudget = true;
      break;
    }

    const redactedCode = maskAndRedactHelperText(matched.code);
    const defTokens = estimateTokens(redactedCode) + 20;
    if (usedTokens + defTokens > maxTokens) {
      truncatedByBudget = true;
      continue;
    }

    const resolved: ResolvedHelperDefinition = {
      symbolName: matched.symbolName,
      filename: matched.filename,
      startLine: matched.startLine,
      endLine: matched.endLine,
      params: matched.params,
      code: matched.code,
      redactedCode,
      depth: item.depth,
      truncated: matched.truncated,
      calledFrom: [item.callSite],
    };

    visited.set(key, resolved);
    orderedDefs.push(resolved);
    usedTokens += defTokens;

    // Follow calls made inside the resolved helper body up to maxDepth
    if (item.depth < maxDepth) {
      const bodyLines = matched.code.split(/\r?\n/);
      for (let i = 0; i < bodyLines.length; i++) {
        let scanSlice = bodyLines[i]!;
        if (i === 0) {
          const braceIdx = scanSlice.indexOf("{");
          const arrowIdx = scanSlice.indexOf("=>");
          if (braceIdx >= 0) {
            scanSlice = scanSlice.slice(braceIdx + 1);
          } else if (arrowIdx >= 0) {
            scanSlice = scanSlice.slice(arrowIdx + 2);
          } else {
            continue;
          }
          if (!scanSlice.trim()) continue;
        }
        const innerCalls = extractCallsFromLine(scanSlice);
        for (const innerCall of innerCalls) {
          queue.push(
            ...resolveCallTargetsInFile(
              matched.filename,
              innerCall,
              matched.startLine + i,
              bodyLines[i]!,
              item.depth + 1,
            ),
          );
        }
      }
    }
  }

  const formatted = formatHelperContextSection(orderedDefs, { maxTokens, maxChars });
  return {
    definitions: orderedDefs,
    formattedContext: formatted.formattedContext,
    estimatedTokens: formatted.estimatedTokens,
    truncatedByBudget: truncatedByBudget || formatted.truncatedByBudget,
  };
}
