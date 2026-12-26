/**
 * Deterministic Arbitrary File Upload Security Rules (#3193)
 *
 * Detects unsafe file upload configurations and client-controlled upload paths (CWE-434):
 *
 * 1. `SEC_UPLOAD_NODE_MISSING_LIMITS_FILTER` (`CWE-434`):
 *    - `multer(...)` without `limits` (`fileSize`) and `fileFilter`
 *    - `formidable(...)` / `new IncomingForm(...)` without `maxFileSize` and `filter`
 *    - `busboy(...)` / `new Busboy(...)` without `limits` (`fileSize`) and MIME/magic validation
 *    - `req.file.originalname` / `file.originalname` / `originalFilename` / `info.filename`
 *      used directly to build a storage destination path instead of a random server-generated name
 *
 * 2. `SEC_UPLOAD_PYTHON_UNVALIDATED_FILENAME` (`CWE-434`):
 *    - Flask `request.files` / `.save(...)` using client-supplied `.filename` without
 *      `secure_filename` or random server-generated naming and size/type/magic-byte validation
 *    - Django `request.FILES` / `default_storage.save` / `FileSystemStorage` saving uploads with
 *      unvalidated `.name` or missing `FileExtensionValidator` / validators / size & type checks
 *
 * Wired into the `pattern-rules.ts` pipeline (`scanFileWithPatternRules`) as well as
 * `REGISTERED_RULE_RUNNERS`.
 */

import { addedLines, parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { detectFileLanguage } from "@/lib/scanner/language-detector";
import { createRuleDisableFilter } from "./disable-resolver";

export const FILE_UPLOAD_RULE_IDS = {
  NODE_UNSAFE_UPLOAD: "SEC_UPLOAD_NODE_MISSING_LIMITS_FILTER",
  PYTHON_UNSAFE_UPLOAD: "SEC_UPLOAD_PYTHON_UNVALIDATED_FILENAME",
} as const;

export type FileUploadRuleId = (typeof FILE_UPLOAD_RULE_IDS)[keyof typeof FILE_UPLOAD_RULE_IDS];

export interface FileUploadRuleOptions {
  enabled?: boolean;
  disabledRules?: readonly string[];
  repositoryId?: string;
}

const JS_TS_FILE_RE = /\.(?:[cm]?[jt]sx?)$/i;
const PY_FILE_RE = /\.pyw?$/i;

const RANDOM_NAME_HINT_RE =
  /\b(?:randomUUID|randomBytes|uuidv4|uuid4|uuid\.uuid4|secrets\.token_hex|nanoid|cuid)\b/;
const NODE_MIME_OR_MAGIC_RE =
  /\b(?:fileFilter|filter\s*:|fileTypeFromBuffer|file-type|fromBuffer|mmmagic|magic|ALLOWED_MIME|ALLOWED_TYPES|allowedMimeTypes|mimetype|content-type)\b/i;
const PYTHON_VALIDATOR_OR_FILTER_RE =
  /\b(?:secure_filename|get_valid_filename|FileExtensionValidator|validators|ALLOWED_EXTENSIONS|ALLOWED_MIME|magic\.from_buffer|filetype\.guess|imghdr|content_type|MIME|validate_)\b/;
const PYTHON_SIZE_LIMIT_HINT_RE =
  /\b(?:MAX_CONTENT_LENGTH|MAX_UPLOAD_SIZE|max_size|max_file_size|FILE_UPLOAD_MAX_MEMORY_SIZE|DATA_UPLOAD_MAX_MEMORY_SIZE|content_length)\b/;

function lineNumberAt(text: string, offset: number): number {
  let line = 1;
  const limit = Math.min(offset, text.length);
  for (let i = 0; i < limit; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

function isCommentLine(line: string): boolean {
  const t = line.trim();
  return !t || t.startsWith("//") || t.startsWith("/*") || t.startsWith("*") || t.startsWith("#");
}

function extractBalancedParenSpan(
  text: string,
  openParenSearchStart: number,
): {
  body: string;
  endIdx: number;
} {
  const openIdx = text.indexOf("(", openParenSearchStart);
  if (openIdx < 0 || openIdx - openParenSearchStart > 120) {
    return { body: "", endIdx: openParenSearchStart };
  }

  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  const maxEnd = Math.min(text.length, openIdx + 4000);

  for (let i = openIdx; i < maxEnd; i++) {
    const ch = text[i]!;
    const prev = i > 0 ? text[i - 1] : "";
    if (prev !== "\\") {
      if (ch === "'" && !inDouble && !inTemplate) inSingle = !inSingle;
      else if (ch === '"' && !inSingle && !inTemplate) inDouble = !inDouble;
      else if (ch === "`" && !inSingle && !inDouble) inTemplate = !inTemplate;
    }
    if (inSingle || inDouble || inTemplate) continue;
    if (ch === "(") depth++;
    else if (ch === ")") {
      depth--;
      if (depth === 0) {
        return { body: text.slice(openIdx + 1, i), endIdx: i };
      }
    }
  }

  return { body: text.slice(openIdx + 1, maxEnd), endIdx: maxEnd };
}

function buildUploadRemediation(stack: "node" | "python"): string {
  if (stack === "node") {
    return [
      "Enforce upload size limits, MIME allowlists plus magic-byte inspection, random server-generated filenames, and store uploaded files outside the web root:",
      "```ts",
      "const upload = multer({",
      "  limits: { fileSize: 5 * 1024 * 1024, files: 1 },",
      "  fileFilter: (_req, file, cb) => {",
      '    const allowed = new Set(["image/png", "image/jpeg", "application/pdf"]);',
      "    cb(null, allowed.has(file.mimetype));",
      "  },",
      "  storage: multer.diskStorage({",
      '    destination: "/var/app/private-uploads", // outside web root',
      "    filename: (_req, file, cb) => cb(null, `${crypto.randomUUID()}${path.extname(file.originalname).toLowerCase()}`),",
      "  }),",
      "});",
      "// Verify magic bytes after buffering/writing (e.g. fileTypeFromBuffer).",
      "```",
    ].join("\n");
  }

  return [
    "Store uploads outside the web root with random server-generated names (`uuid.uuid4`), strict size limits (`MAX_CONTENT_LENGTH`), and MIME plus magic-byte validation (`python-magic` / `FileExtensionValidator`):",
    "```python",
    'app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024',
    'UPLOAD_DIR = "/var/app/private-uploads"  # outside web root',
    "ext = os.path.splitext(secure_filename(uploaded.filename or ''))[1].lower()",
    'if ext not in {".png", ".jpg", ".pdf"}:',
    '    abort(400, "Unsupported file type")',
    "mime = magic.from_buffer(uploaded.stream.read(2048), mime=True)",
    "uploaded.stream.seek(0)",
    'safe_name = f"{uuid.uuid4().hex}{ext}"',
    "uploaded.save(os.path.join(UPLOAD_DIR, safe_name))",
    "```",
  ].join("\n");
}

function makeUploadFinding(params: {
  ruleId: FileUploadRuleId;
  stack: "node" | "python";
  fileLocation: string;
  lineNumber: number;
  codeSnippet: string;
  summary: string;
  sigToken: string;
  repositoryId: string;
  language: string;
}): ScanFinding {
  const remediation = buildUploadRemediation(params.stack);
  const sigInput = `${params.ruleId}:${params.fileLocation}:${params.sigToken}`;

  return {
    type: "Arbitrary File Upload",
    category: "file-upload",
    severity: "HIGH",
    confidence: "HIGH",
    confidenceReason: `Deterministic CWE-434 file upload rule (${params.ruleId})`,
    fileLocation: params.fileLocation,
    lineStart: params.lineNumber,
    lineEnd: params.lineNumber,
    codeSnippet: params.codeSnippet,
    description: `[${params.ruleId}] (CWE-434) ${params.summary}\n\n${remediation}`,
    remediation,
    guidance: remediation,
    cwe: "CWE-434",
    matchedSignatures: [params.ruleId, "CWE-434"],
    complianceTags: ["CWE-434"],
    language: params.language,
    fingerprint: computeFingerprint(
      params.repositoryId,
      params.fileLocation,
      "Arbitrary File Upload",
      sigInput,
    ),
    dynamicFingerprint: computeDynamicFingerprint(
      params.repositoryId,
      params.fileLocation,
      "Arbitrary File Upload",
      sigInput,
    ).fingerprint,
  };
}

function isLineAdded(lineNum: number, addedSet: Set<number> | null): boolean {
  return !addedSet || addedSet.has(lineNum);
}

function inspectNodeUploadSource(
  filename: string,
  source: string,
  addedLineNumbers: Set<number> | null,
  repositoryId: string,
  language: string,
): ScanFinding[] {
  const findings: ScanFinding[] = [];
  const lines = source.split("\n");
  const seenKeys = new Set<string>();

  const pushUnique = (finding: ScanFinding, key: string) => {
    if (seenKeys.has(key)) return;
    seenKeys.add(key);
    findings.push(finding);
  };

  // 1. Multer configuration checks: multer(...)
  if (/\bmulter\b/.test(source)) {
    const multerRegex = /\bmulter\s*\(/g;
    let m: RegExpExecArray | null;
    while ((m = multerRegex.exec(source)) !== null) {
      const startLine = lineNumberAt(source, m.index);
      if (isCommentLine(lines[startLine - 1] ?? "")) continue;

      const span = extractBalancedParenSpan(source, m.index);
      const endLine = lineNumberAt(source, span.endIdx);
      let anyAdded = false;
      for (let ln = startLine; ln <= endLine; ln++) {
        if (isLineAdded(ln, addedLineNumbers)) {
          anyAdded = true;
          break;
        }
      }
      if (!anyAdded) continue;

      const body = span.body;
      const hasLimits =
        /\blimits\s*:/.test(body) && /\b(?:fileSize|files|parts|fieldSize)\s*:/.test(body);
      const hasFilter = /\bfileFilter\s*:/.test(body) || NODE_MIME_OR_MAGIC_RE.test(body);

      if (!hasLimits || !hasFilter) {
        const missing =
          !hasLimits && !hasFilter
            ? "file size `limits` and a `fileFilter` MIME/type check"
            : !hasLimits
              ? "file size `limits` (`limits.fileSize`)"
              : "a `fileFilter` MIME/type restriction";
        pushUnique(
          makeUploadFinding({
            ruleId: FILE_UPLOAD_RULE_IDS.NODE_UNSAFE_UPLOAD,
            stack: "node",
            fileLocation: filename,
            lineNumber: startLine,
            codeSnippet: (lines[startLine - 1] ?? m[0]).trim(),
            summary: `Multer upload middleware in \`${filename}\` is configured without ${missing}.`,
            sigToken: `multer:${startLine}`,
            repositoryId,
            language,
          }),
          `multer:${startLine}`,
        );
      }
    }
  }

  // 2. Formidable configuration checks: formidable(...) / new IncomingForm(...) / new formidable.IncomingForm(...)
  if (/\b(?:formidable|IncomingForm)\b/.test(source)) {
    const formRegex = /\b(?:new\s+(?:formidable\.)?IncomingForm|formidable)\s*\(/g;
    let m: RegExpExecArray | null;
    while ((m = formRegex.exec(source)) !== null) {
      const startLine = lineNumberAt(source, m.index);
      if (isCommentLine(lines[startLine - 1] ?? "")) continue;

      const span = extractBalancedParenSpan(source, m.index);
      const endLine = lineNumberAt(source, span.endIdx);
      let anyAdded = false;
      for (let ln = startLine; ln <= endLine; ln++) {
        if (isLineAdded(ln, addedLineNumbers)) {
          anyAdded = true;
          break;
        }
      }
      if (!anyAdded) continue;

      const body = span.body;
      const hasLimits = /\b(?:maxFileSize|maxTotalFileSize|maxFieldsSize)\s*:/.test(body);
      const hasFilter = /\bfilter\s*:/.test(body) || NODE_MIME_OR_MAGIC_RE.test(source);

      if (!hasLimits || !hasFilter) {
        pushUnique(
          makeUploadFinding({
            ruleId: FILE_UPLOAD_RULE_IDS.NODE_UNSAFE_UPLOAD,
            stack: "node",
            fileLocation: filename,
            lineNumber: startLine,
            codeSnippet: (lines[startLine - 1] ?? m[0]).trim(),
            summary: `Formidable parser in \`${filename}\` lacks explicit size limits (\`maxFileSize\`) or upload \`filter\` validation.`,
            sigToken: `formidable:${startLine}`,
            repositoryId,
            language,
          }),
          `formidable:${startLine}`,
        );
      }
    }
  }

  // 3. Busboy configuration checks: busboy(...) / new Busboy(...)
  if (/\bbusboy\b/i.test(source)) {
    const busboyRegex = /\b(?:new\s+)?[Bb]usboy\s*\(/g;
    let m: RegExpExecArray | null;
    while ((m = busboyRegex.exec(source)) !== null) {
      const startLine = lineNumberAt(source, m.index);
      if (isCommentLine(lines[startLine - 1] ?? "")) continue;

      const span = extractBalancedParenSpan(source, m.index);
      const endLine = lineNumberAt(source, span.endIdx);
      let anyAdded = false;
      for (let ln = startLine; ln <= endLine; ln++) {
        if (isLineAdded(ln, addedLineNumbers)) {
          anyAdded = true;
          break;
        }
      }
      if (!anyAdded) continue;

      const body = span.body;
      const hasLimits = /\blimits\s*:/.test(body) && /\b(?:fileSize|files)\s*:/.test(body);
      const hasFilter = NODE_MIME_OR_MAGIC_RE.test(source);

      if (!hasLimits || !hasFilter) {
        pushUnique(
          makeUploadFinding({
            ruleId: FILE_UPLOAD_RULE_IDS.NODE_UNSAFE_UPLOAD,
            stack: "node",
            fileLocation: filename,
            lineNumber: startLine,
            codeSnippet: (lines[startLine - 1] ?? m[0]).trim(),
            summary: `Busboy upload parser in \`${filename}\` lacks \`limits.fileSize\` and/or MIME type & magic-byte validation.`,
            sigToken: `busboy:${startLine}`,
            repositoryId,
            language,
          }),
          `busboy:${startLine}`,
        );
      }
    }
  }

  // 4. Client-provided filename (`originalname` / `originalFilename` / busboy `info.filename`) built into storage path
  const CLIENT_NAME_IN_PATH_RE =
    /\b(?:[A-Za-z0-9_]+(?:\[[^\]]+\])?[!?]?\.){1,3}(?:originalname|originalFilename)\b|\binfo\.filename\b/;
  const PATH_SINK_CONTEXT_RE =
    /\b(?:path\.(?:join|resolve)|cb\s*\(|createWriteStream|writeFile(?:Sync)?|rename(?:Sync)?|fs\.promises|destPath|targetPath|uploadPath|saveTo)\b/;

  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    if (!isLineAdded(lineNum, addedLineNumbers)) continue;
    const line = lines[i]!;
    if (isCommentLine(line)) continue;

    if (!CLIENT_NAME_IN_PATH_RE.test(line)) continue;
    if (!PATH_SINK_CONTEXT_RE.test(line)) continue;

    // Allow `path.extname(file.originalname)` when paired with a random server-generated name
    const usesOnlyExtension =
      /\bpath\.extname\s*\([^)]*(?:originalname|originalFilename|info\.filename)[^)]*\)/.test(
        line,
      ) && RANDOM_NAME_HINT_RE.test(lines.slice(Math.max(0, i - 2), i + 2).join("\n"));
    if (usesOnlyExtension) continue;

    pushUnique(
      makeUploadFinding({
        ruleId: FILE_UPLOAD_RULE_IDS.NODE_UNSAFE_UPLOAD,
        stack: "node",
        fileLocation: filename,
        lineNumber: lineNum,
        codeSnippet: line.trim(),
        summary: `Client-provided filename (\`originalname\` / \`originalFilename\` / \`info.filename\`) is used directly to build an upload storage path in \`${filename}\`.`,
        sigToken: `client-name:${lineNum}`,
        repositoryId,
        language,
      }),
      `client-name:${lineNum}`,
    );
  }

  return findings;
}

function inspectPythonUploadSource(
  filename: string,
  source: string,
  addedLineNumbers: Set<number> | null,
  repositoryId: string,
  language: string,
): ScanFinding[] {
  const findings: ScanFinding[] = [];
  const lines = source.split("\n");

  const hasFlaskUpload = /\brequest\.files\b/.test(source) || /\bwerkzeug\b/.test(source);
  const hasDjangoUpload =
    /\brequest\.FILES\b/.test(source) ||
    /\bFileSystemStorage\b/.test(source) ||
    /\bdefault_storage\.save\b/.test(source);

  if (!hasFlaskUpload && !hasDjangoUpload) {
    return findings;
  }

  const fileHasSizeLimit = PYTHON_SIZE_LIMIT_HINT_RE.test(source);

  // Detect dangerous upload save/path lines in Flask & Django
  const UNSAFE_PY_SAVE_RE =
    /\.save\s*\(|\bdefault_storage\.save\s*\(|\bos\.path\.join\s*\([^)]*\.(?:filename|name)\b|\bopen\s*\([^)]*\.(?:filename|name)\b/;

  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    if (!isLineAdded(lineNum, addedLineNumbers)) continue;
    const line = lines[i]!;
    if (isCommentLine(line)) continue;

    if (!UNSAFE_PY_SAVE_RE.test(line)) continue;

    const windowStart = Math.max(0, i - 10);
    const windowEnd = Math.min(lines.length, i + 4);
    const windowText = lines.slice(windowStart, windowEnd).join("\n");

    const usesClientNameDirectly =
      /\.(?:filename|name)\b/.test(line) &&
      !line.includes("secure_filename(") &&
      !line.includes("get_valid_filename(") &&
      !line.includes("os.path.splitext(") &&
      !RANDOM_NAME_HINT_RE.test(line);

    const hasSafeNamingInWindow =
      line.includes("secure_filename(") ||
      line.includes("get_valid_filename(") ||
      RANDOM_NAME_HINT_RE.test(windowText);

    const hasValidatorInWindow = PYTHON_VALIDATOR_OR_FILTER_RE.test(windowText);

    // Flag if saving directly with raw client filename OR missing sanitizer/random name OR missing validators/limits
    if (
      usesClientNameDirectly ||
      !hasSafeNamingInWindow ||
      (!hasValidatorInWindow && !fileHasSizeLimit)
    ) {
      findings.push(
        makeUploadFinding({
          ruleId: FILE_UPLOAD_RULE_IDS.PYTHON_UNSAFE_UPLOAD,
          stack: "python",
          fileLocation: filename,
          lineNumber: lineNum,
          codeSnippet: line.trim(),
          summary: `Uploaded file in \`${filename}\` is saved without randomized server naming / \`secure_filename\` sanitization and upload validation (size limit, MIME/extension/magic-byte checks).`,
          sigToken: `py-upload:${lineNum}`,
          repositoryId,
          language,
        }),
      );
    }
  }

  return findings;
}

function reconstructPatchAddedText(patch: string): {
  text: string;
  addedLineNumbers: Set<number>;
} {
  if (patch.includes("@@")) {
    const parsed = parseUnifiedPatch(patch);
    const added = addedLines(parsed);
    const byLine = new Map<number, string>();
    let maxLine = 0;
    for (const l of parsed.lines) {
      byLine.set(l.number, l.content);
      if (l.number > maxLine) maxLine = l.number;
    }
    const all: string[] = [];
    for (let n = 1; n <= maxLine; n++) {
      all.push(byLine.get(n) ?? "");
    }
    return {
      text: all.join("\n"),
      addedLineNumbers: new Set(added.map((a) => a.number)),
    };
  }

  const rawLines = patch.replace(/\r\n/g, "\n").split("\n");
  const added = new Set<number>();
  const kept: string[] = [];
  let lineNum = 1;
  for (const line of rawLines) {
    if (line.startsWith("+++") || line.startsWith("---")) continue;
    if (line.startsWith("+")) {
      kept.push(line.slice(1));
      added.add(lineNum);
      lineNum++;
    } else if (!line.startsWith("-")) {
      kept.push(line.startsWith(" ") ? line.slice(1) : line);
      lineNum++;
    }
  }
  return { text: kept.join("\n"), addedLineNumbers: added };
}

/**
 * Pattern-pipeline hook matching prototype-pollution wiring inside `pattern-rules.ts` (#3193).
 */
export function scanChangedFileForUnsafeUpload(
  file: FileChange,
  repositoryId = "default-repo",
  options: { enabled?: boolean; disabledRules?: readonly string[] } = {},
): ScanFinding[] {
  const filter = createRuleDisableFilter(
    {
      enabled: options.enabled,
      disabledRules: options.disabledRules ? [...options.disabledRules] : undefined,
    },
    "patterns",
  );
  if (filter.familyDisabled) return [];

  const isJsTs = JS_TS_FILE_RE.test(file.filename);
  const isPy = PY_FILE_RE.test(file.filename);
  if (!isJsTs && !isPy) return [];

  let source = "";
  let addedLineNumbers: Set<number> | null = null;
  if (file.content && file.content.trim()) {
    source = file.content.replace(/\r\n/g, "\n");
  }
  if (file.patch && file.patch.trim()) {
    const reconstructed = reconstructPatchAddedText(file.patch);
    if (!source) {
      source = reconstructed.text;
    }
    if (reconstructed.addedLineNumbers.size > 0) {
      addedLineNumbers = reconstructed.addedLineNumbers;
    }
  }
  if (!source.trim()) return [];

  const language = detectFileLanguage(file.filename).language;

  if (isJsTs && !filter.isRuleDisabled(FILE_UPLOAD_RULE_IDS.NODE_UNSAFE_UPLOAD)) {
    return inspectNodeUploadSource(file.filename, source, addedLineNumbers, repositoryId, language);
  }
  if (isPy && !filter.isRuleDisabled(FILE_UPLOAD_RULE_IDS.PYTHON_UNSAFE_UPLOAD)) {
    return inspectPythonUploadSource(
      file.filename,
      source,
      addedLineNumbers,
      repositoryId,
      language,
    );
  }

  return [];
}

/**
 * Standalone runner over changed files (also invoked via `pattern-rules.ts`) (#3193).
 */
export function runFileUploadRules(
  files: readonly FileChange[],
  options: FileUploadRuleOptions = {},
): ScanFinding[] {
  const repositoryId = options.repositoryId || "default-repo";
  const out: ScanFinding[] = [];
  for (const file of files) {
    out.push(...scanChangedFileForUnsafeUpload(file, repositoryId, options));
  }
  return out;
}
