import { z } from "zod";

export const SECUREFLOW_YAML_FILE = ".secureflow.yml";

export type YamlValidationErrorCode =
  | "SYNTAX_ERROR"
  | "UNKNOWN_KEY"
  | "INVALID_SEVERITY"
  | "INVALID_GLOB"
  | "INVALID_TYPE"
  | "INVALID_EXPIRY"
  | "UNKNOWN_SECTION"
  | "FILE_NOT_FOUND";

export interface YamlValidationError {
  file: string;
  line: number;
  column?: number | undefined;
  message: string;
  code: YamlValidationErrorCode;
}

export type YamlMinSeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

export interface NormalizedSecureFlowYamlConfig {
  version: 1;
  ignore: string[];
  minSeverity?: YamlMinSeverity | undefined;
  /** Per-policy overrides mapped by identifier -> enabled (`true`) or disabled (`false`). */
  policyOverrides: Record<string, boolean>;
}

export interface ParseSecureFlowYamlResult {
  valid: boolean;
  config: NormalizedSecureFlowYamlConfig | null;
  errors: string[];
  validationErrors: YamlValidationError[];
}

function isValidYamlGlob(glob: unknown): glob is string {
  if (typeof glob !== "string") return false;
  const trimmed = glob.trim();
  if (trimmed.length === 0 || trimmed.includes("\0") || trimmed.includes("***")) {
    return false;
  }

  let inBracket = false;
  let inBrace = false;
  for (let i = 0; i < trimmed.length; i++) {
    const ch = trimmed[i];
    if (ch === "\\") {
      i++;
      continue;
    }
    if (ch === "[") {
      if (inBracket) return false;
      inBracket = true;
    } else if (ch === "]") {
      if (!inBracket) return false;
      inBracket = false;
    } else if (ch === "{") {
      if (inBrace) return false;
      inBrace = true;
    } else if (ch === "}") {
      if (!inBrace) return false;
      inBrace = false;
    }
  }
  return !inBracket && !inBrace;
}

const yamlGlobSchema = z
  .string({ message: "Ignore pattern must be a string" })
  .transform((val) => val.trim())
  .refine((val) => val.length > 0, {
    message: "Ignore glob pattern must not be empty",
  })
  .refine((val) => isValidYamlGlob(val), {
    message: "Invalid ignore glob pattern (unbalanced brackets/braces or invalid wildcard)",
  });

const VALID_SEVERITIES = new Set(["CRITICAL", "HIGH", "MEDIUM", "LOW"]);

const yamlSeveritySchema = z
  .string({
    message: "minSeverity must be one of CRITICAL, HIGH, MEDIUM, or LOW",
  })
  .transform((val) => val.trim().toUpperCase())
  .refine((val): val is YamlMinSeverity => VALID_SEVERITIES.has(val), {
    message: "Invalid minSeverity; expected one of CRITICAL, HIGH, MEDIUM, or LOW",
  });

const policyOverrideEntrySchema = z.union([
  z.boolean({ message: "Policy override must be a boolean, 'enabled'/'disabled', or { enabled }" }),
  z
    .string()
    .transform((v) => v.trim().toLowerCase())
    .refine((v) => v === "enabled" || v === "disabled", {
      message: "String policy override must be 'enabled' or 'disabled'",
    })
    .transform((v) => v === "enabled"),
  z
    .object({
      enabled: z.boolean({ message: "Policy override object requires boolean 'enabled'" }),
    })
    .strict(),
]);

const policyListOverridesSchema = z
  .object({
    enable: z.array(z.string().trim().min(1, "Policy identifier must not be empty")).optional(),
    disable: z.array(z.string().trim().min(1, "Policy identifier must not be empty")).optional(),
  })
  .strict();

export const secureFlowYamlSchema = z
  .object({
    version: z
      .union([z.literal(1), z.literal("1")], {
        message: "Unsupported config version; expected 1",
      })
      .optional(),
    ignore: z
      .array(yamlGlobSchema, { message: "'ignore' must be an array of glob strings" })
      .optional(),
    ignorePaths: z
      .array(yamlGlobSchema, { message: "'ignorePaths' must be an array of glob strings" })
      .optional(),
    minSeverity: yamlSeveritySchema.optional(),
    policies: z
      .union([
        policyListOverridesSchema,
        z.record(
          z.string().trim().min(1, "Policy identifier must not be empty"),
          policyOverrideEntrySchema,
        ),
      ])
      .optional(),
  })
  .strict();

export type SecureFlowYamlInput = z.input<typeof secureFlowYamlSchema>;

// ---- Line-aware YAML parser (zero external dependencies) ----

interface YamlLine {
  lineNumber: number;
  indent: number;
  raw: string;
  content: string;
}

class YamlSyntaxError extends Error {
  constructor(
    message: string,
    readonly line: number,
    readonly column = 1,
  ) {
    super(message);
    this.name = "YamlSyntaxError";
  }
}

function stripYamlComment(text: string, lineNumber: number): string {
  let quote: "'" | '"' | null = null;
  let flowDepth = 0;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (quote === '"') {
      if (ch === "\\" && i + 1 < text.length) {
        i++;
      } else if (ch === '"') {
        quote = null;
      }
      continue;
    }
    if (quote === "'") {
      if (ch === "'" && text[i + 1] === "'") {
        i++;
      } else if (ch === "'") {
        quote = null;
      }
      continue;
    }

    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === "[" || ch === "{") {
      flowDepth++;
      continue;
    }
    if (ch === "]" || ch === "}") {
      flowDepth = Math.max(0, flowDepth - 1);
      continue;
    }
    if (ch === "#" && (i === 0 || /\s/.test(text[i - 1]!))) {
      return text.slice(0, i).trimEnd();
    }
  }

  if (quote !== null) {
    throw new YamlSyntaxError(`Unterminated ${quote} string literal`, lineNumber, 1);
  }
  if (flowDepth < 0) {
    throw new YamlSyntaxError("Unexpected closing bracket", lineNumber, 1);
  }

  return text.trimEnd();
}

function parseQuotedScalar(raw: string, quote: '"' | "'", lineNumber: number): string {
  if (raw.length < 2 || raw[raw.length - 1] !== quote) {
    throw new YamlSyntaxError(`Unterminated ${quote} string literal`, lineNumber, 1);
  }
  const inner = raw.slice(1, -1);
  if (quote === "'") {
    return inner.replace(/''/g, "'");
  }
  let out = "";
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i]!;
    if (ch === "\\" && i + 1 < inner.length) {
      const next = inner[i + 1]!;
      i++;
      if (next === "n") out += "\n";
      else if (next === "r") out += "\r";
      else if (next === "t") out += "\t";
      else out += next;
    } else {
      out += ch;
    }
  }
  return out;
}

function splitFlowItems(inner: string, lineNumber: number): string[] {
  const items: string[] = [];
  let current = "";
  let quote: "'" | '"' | null = null;
  let depth = 0;

  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i]!;
    if (quote === '"') {
      current += ch;
      if (ch === "\\" && i + 1 < inner.length) {
        current += inner[++i];
      } else if (ch === '"') {
        quote = null;
      }
      continue;
    }
    if (quote === "'") {
      current += ch;
      if (ch === "'" && inner[i + 1] === "'") {
        current += inner[++i];
      } else if (ch === "'") {
        quote = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      current += ch;
      continue;
    }
    if (ch === "[" || ch === "{") {
      depth++;
      current += ch;
      continue;
    }
    if (ch === "]" || ch === "}") {
      depth--;
      if (depth < 0) {
        throw new YamlSyntaxError(`Unexpected '${ch}' in flow collection`, lineNumber, 1);
      }
      current += ch;
      continue;
    }
    if (ch === "," && depth === 0) {
      if (current.trim().length === 0) {
        throw new YamlSyntaxError("Unexpected empty element before ','", lineNumber, 1);
      }
      items.push(current.trim());
      current = "";
      continue;
    }
    current += ch;
  }

  if (quote !== null || depth !== 0) {
    throw new YamlSyntaxError("Unclosed flow collection", lineNumber, 1);
  }

  if (current.trim().length > 0) {
    items.push(current.trim());
  }
  return items;
}

function findUnquotedColon(text: string): number {
  let quote: "'" | '"' | null = null;
  let depth = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (quote === '"') {
      if (ch === "\\" && i + 1 < text.length) i++;
      else if (ch === '"') quote = null;
      continue;
    }
    if (quote === "'") {
      if (ch === "'" && text[i + 1] === "'") i++;
      else if (ch === "'") quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === "[" || ch === "{") {
      depth++;
      continue;
    }
    if (ch === "]" || ch === "}") {
      depth = Math.max(0, depth - 1);
      continue;
    }
    if (ch === ":" && depth === 0) {
      const next = text[i + 1];
      if (next === undefined || /\s/.test(next)) {
        return i;
      }
    }
  }
  return -1;
}

function parseInlineValue(rawInput: string, lineNumber: number): unknown {
  const raw = rawInput.trim();
  if (raw === "" || raw === "null" || raw === "~") return null;
  if (raw === "true" || raw === "TRUE" || raw === "True") return true;
  if (raw === "false" || raw === "FALSE" || raw === "False") return false;

  if ((raw.startsWith('"') && raw.endsWith('"')) || (raw.startsWith("'") && raw.endsWith("'"))) {
    return parseQuotedScalar(raw, raw[0] as '"' | "'", lineNumber);
  }
  if (raw.startsWith('"') || raw.startsWith("'")) {
    throw new YamlSyntaxError("Unterminated quoted string", lineNumber, 1);
  }

  if (raw.startsWith("[")) {
    if (!raw.endsWith("]")) {
      throw new YamlSyntaxError("Unclosed inline array '['", lineNumber, 1);
    }
    const inner = raw.slice(1, -1).trim();
    if (!inner) return [];
    return splitFlowItems(inner, lineNumber).map((item) => parseInlineValue(item, lineNumber));
  }

  if (raw.startsWith("{")) {
    if (!raw.endsWith("}")) {
      throw new YamlSyntaxError("Unclosed inline mapping '{'", lineNumber, 1);
    }
    const inner = raw.slice(1, -1).trim();
    if (!inner) return {};
    const out: Record<string, unknown> = {};
    for (const pair of splitFlowItems(inner, lineNumber)) {
      const colonIdx = findUnquotedColon(pair);
      if (colonIdx === -1) {
        throw new YamlSyntaxError(`Expected ':' in inline mapping entry '${pair}'`, lineNumber, 1);
      }
      const keyRaw = pair.slice(0, colonIdx).trim();
      const valRaw = pair.slice(colonIdx + 1).trim();
      const key =
        (keyRaw.startsWith('"') || keyRaw.startsWith("'")) && keyRaw.length >= 2
          ? parseQuotedScalar(keyRaw, keyRaw[0] as '"' | "'", lineNumber)
          : keyRaw;
      if (!key) {
        throw new YamlSyntaxError("Empty key in inline mapping", lineNumber, 1);
      }
      if (Object.prototype.hasOwnProperty.call(out, key)) {
        throw new YamlSyntaxError(`Duplicate key '${key}'`, lineNumber, 1);
      }
      out[key] = valRaw ? parseInlineValue(valRaw, lineNumber) : null;
    }
    return out;
  }

  if (/^-?(?:0|[1-9]\d*)(?:\.\d+)?$/.test(raw)) {
    const num = Number(raw);
    if (Number.isFinite(num)) return num;
  }

  return raw;
}

function parseYamlKey(rawKey: string, lineNumber: number): string {
  const trimmed = rawKey.trim();
  if (!trimmed) {
    throw new YamlSyntaxError("Empty mapping key", lineNumber, 1);
  }
  if (trimmed.startsWith('"') || trimmed.startsWith("'")) {
    return parseQuotedScalar(trimmed, trimmed[0] as '"' | "'", lineNumber);
  }
  return trimmed;
}

function preprocessYamlLines(content: string): YamlLine[] {
  const rawLines = content.split(/\r?\n/);
  const lines: YamlLine[] = [];

  for (let i = 0; i < rawLines.length; i++) {
    const rawLine = rawLines[i]!;
    const lineNumber = i + 1;

    // Reject tabs in leading indentation
    const leadingWhitespaceMatch = /^([ \t]*)/.exec(rawLine);
    const leadingWhitespace = leadingWhitespaceMatch?.[1] ?? "";
    if (leadingWhitespace.includes("\t")) {
      throw new YamlSyntaxError(
        "Tabs are not allowed in YAML indentation; use spaces instead",
        lineNumber,
        leadingWhitespace.indexOf("\t") + 1,
      );
    }

    const withoutComment = stripYamlComment(rawLine, lineNumber);
    const trimmed = withoutComment.trim();
    if (!trimmed || trimmed === "---" || trimmed === "...") {
      continue;
    }

    const indent = leadingWhitespace.length;
    lines.push({
      lineNumber,
      indent,
      raw: rawLine,
      content: withoutComment.slice(indent),
    });
  }

  return lines;
}

function isSequenceItem(text: string): boolean {
  return text === "-" || text.startsWith("- ");
}

function parseYamlBlock(
  lines: YamlLine[],
  startIndex: number,
  expectedIndent: number,
  prefixPath: string,
  lineMap: Map<string, number>,
): { value: unknown; nextIndex: number } {
  const first = lines[startIndex];
  if (!first) {
    return { value: {}, nextIndex: startIndex };
  }

  if (isSequenceItem(first.content)) {
    const list: unknown[] = [];
    let idx = startIndex;

    while (idx < lines.length) {
      const line = lines[idx]!;
      if (line.indent < expectedIndent) break;
      if (line.indent > expectedIndent) {
        throw new YamlSyntaxError(
          `Unexpected indentation (expected ${expectedIndent} spaces, got ${line.indent})`,
          line.lineNumber,
          1,
        );
      }
      if (!isSequenceItem(line.content)) break;

      const itemPath = prefixPath ? `${prefixPath}.${list.length}` : String(list.length);
      lineMap.set(itemPath, line.lineNumber);

      const rest = line.content === "-" ? "" : line.content.slice(2).trimStart();
      if (!rest) {
        const nextLine = lines[idx + 1];
        if (nextLine && nextLine.indent > line.indent) {
          const nested = parseYamlBlock(lines, idx + 1, nextLine.indent, itemPath, lineMap);
          list.push(nested.value);
          idx = nested.nextIndex;
        } else {
          list.push(null);
          idx++;
        }
        continue;
      }

      const inlineColon = findUnquotedColon(rest);
      if (inlineColon !== -1 && !rest.startsWith("{") && !rest.startsWith("[")) {
        // Inline mapping item starting inside a sequence: "- enabled: true"
        const syntheticIndent = line.indent + 2;
        const syntheticLines = [...lines];
        syntheticLines[idx] = {
          lineNumber: line.lineNumber,
          indent: syntheticIndent,
          raw: line.raw,
          content: rest,
        };
        const nestedObj = parseYamlBlock(syntheticLines, idx, syntheticIndent, itemPath, lineMap);
        list.push(nestedObj.value);
        idx = nestedObj.nextIndex;
      } else {
        list.push(parseInlineValue(rest, line.lineNumber));
        idx++;
      }
    }

    return { value: list, nextIndex: idx };
  }

  if (findUnquotedColon(first.content) === -1) {
    return {
      value: parseInlineValue(first.content, first.lineNumber),
      nextIndex: startIndex + 1,
    };
  }

  const obj: Record<string, unknown> = {};
  let idx = startIndex;

  while (idx < lines.length) {
    const line = lines[idx]!;
    if (line.indent < expectedIndent) break;
    if (line.indent > expectedIndent) {
      throw new YamlSyntaxError(
        `Unexpected indentation (expected ${expectedIndent} spaces, got ${line.indent})`,
        line.lineNumber,
        1,
      );
    }
    if (isSequenceItem(line.content)) {
      throw new YamlSyntaxError("Unexpected sequence item inside mapping", line.lineNumber, 1);
    }

    const colonIdx = findUnquotedColon(line.content);
    if (colonIdx === -1) {
      throw new YamlSyntaxError(
        `Expected ':' in mapping entry '${line.content}'`,
        line.lineNumber,
        1,
      );
    }

    const key = parseYamlKey(line.content.slice(0, colonIdx), line.lineNumber);
    if (Object.prototype.hasOwnProperty.call(obj, key)) {
      throw new YamlSyntaxError(`Duplicate key '${key}'`, line.lineNumber, 1);
    }

    const keyPath = prefixPath ? `${prefixPath}.${key}` : key;
    lineMap.set(keyPath, line.lineNumber);

    const rest = line.content.slice(colonIdx + 1).trim();
    if (rest.length > 0) {
      obj[key] = parseInlineValue(rest, line.lineNumber);
      idx++;
    } else {
      const nextLine = lines[idx + 1];
      if (
        nextLine &&
        (nextLine.indent > line.indent ||
          (nextLine.indent === line.indent && isSequenceItem(nextLine.content)))
      ) {
        const nested = parseYamlBlock(lines, idx + 1, nextLine.indent, keyPath, lineMap);
        obj[key] = nested.value;
        idx = nested.nextIndex;
      } else {
        obj[key] = null;
        idx++;
      }
    }
  }

  return { value: obj, nextIndex: idx };
}

function parseYamlDocument(content: string): {
  data: unknown;
  lineMap: Map<string, number>;
} {
  const lines = preprocessYamlLines(content);
  const lineMap = new Map<string, number>();

  if (lines.length === 0) {
    return { data: {}, lineMap };
  }

  const first = lines[0]!;
  const parsed = parseYamlBlock(lines, 0, first.indent, "", lineMap);
  if (parsed.nextIndex < lines.length) {
    const trailing = lines[parsed.nextIndex]!;
    throw new YamlSyntaxError(`Unexpected content '${trailing.content}'`, trailing.lineNumber, 1);
  }

  return { data: parsed.value, lineMap };
}

function classifyZodIssueCode(issue: z.core.$ZodIssue): YamlValidationErrorCode {
  if (issue.code === "unrecognized_keys") return "UNKNOWN_KEY";
  const joined = issue.path.map(String).join(".");
  if (joined === "minSeverity") return "INVALID_SEVERITY";
  if (joined.startsWith("ignore.") || joined.startsWith("ignorePaths.")) return "INVALID_GLOB";
  return "INVALID_TYPE";
}

function normalizeParsedYamlConfig(
  parsed: z.infer<typeof secureFlowYamlSchema>,
): NormalizedSecureFlowYamlConfig {
  const ignoreSet = new Set<string>();
  for (const item of parsed.ignore ?? []) {
    ignoreSet.add(item);
  }
  for (const item of parsed.ignorePaths ?? []) {
    ignoreSet.add(item);
  }

  const policyOverrides: Record<string, boolean> = {};
  if (parsed.policies) {
    const rawPolicies = parsed.policies;
    if ("enable" in rawPolicies || "disable" in rawPolicies) {
      const listShape = rawPolicies as {
        enable?: string[] | undefined;
        disable?: string[] | undefined;
      };
      for (const name of listShape.enable ?? []) {
        policyOverrides[name] = true;
      }
      for (const name of listShape.disable ?? []) {
        policyOverrides[name] = false;
      }
    } else {
      for (const [key, val] of Object.entries(rawPolicies as Record<string, unknown>)) {
        if (typeof val === "boolean") {
          policyOverrides[key] = val;
        } else if (val && typeof val === "object" && "enabled" in val) {
          policyOverrides[key] = Boolean((val as { enabled: boolean }).enabled);
        }
      }
    }
  }

  return {
    version: 1,
    ignore: Array.from(ignoreSet),
    ...(parsed.minSeverity !== undefined ? { minSeverity: parsed.minSeverity } : {}),
    policyOverrides,
  };
}

/**
 * Parses and validates `.secureflow.yml` content with a strict Zod schema.
 */
export function parseSecureFlowYaml(
  content: string,
  filePath = SECUREFLOW_YAML_FILE,
): ParseSecureFlowYamlResult {
  if (typeof content !== "string") {
    const err: YamlValidationError = {
      file: filePath,
      line: 1,
      message: `${filePath} content must be a string`,
      code: "INVALID_TYPE",
    };
    return {
      valid: false,
      config: null,
      errors: [err.message],
      validationErrors: [err],
    };
  }

  let data: unknown;
  let lineMap: Map<string, number>;
  try {
    const doc = parseYamlDocument(content);
    data = doc.data;
    lineMap = doc.lineMap;
  } catch (err) {
    const syntaxErr = err instanceof YamlSyntaxError ? err : null;
    const line = syntaxErr?.line ?? 1;
    const column = syntaxErr?.column ?? 1;
    const message = `Invalid YAML syntax in ${filePath} (line ${line}): ${
      err instanceof Error ? err.message : String(err)
    }`;
    const validationErr: YamlValidationError = {
      file: filePath,
      line,
      column,
      message,
      code: "SYNTAX_ERROR",
    };
    return {
      valid: false,
      config: null,
      errors: [message],
      validationErrors: [validationErr],
    };
  }

  if (data === null || data === undefined) {
    return {
      valid: true,
      config: { version: 1, ignore: [], policyOverrides: {} },
      errors: [],
      validationErrors: [],
    };
  }

  if (typeof data !== "object" || Array.isArray(data)) {
    const msg = `Top-level value in ${filePath} must be a YAML mapping/object`;
    const validationErr: YamlValidationError = {
      file: filePath,
      line: 1,
      column: 1,
      message: msg,
      code: "INVALID_TYPE",
    };
    return {
      valid: false,
      config: null,
      errors: [msg],
      validationErrors: [validationErr],
    };
  }

  const result = secureFlowYamlSchema.safeParse(data);
  if (!result.success) {
    const validationErrors: YamlValidationError[] = [];
    const errors: string[] = [];

    for (const issue of result.error.issues) {
      const pathStr = issue.path.map(String).join(".");
      let line = pathStr ? lineMap.get(pathStr) : undefined;
      if (line === undefined && issue.code === "unrecognized_keys" && Array.isArray(issue.keys)) {
        const firstKey = String(issue.keys[0] ?? "");
        const candidatePath = pathStr ? `${pathStr}.${firstKey}` : firstKey;
        line = lineMap.get(candidatePath);
      }
      if (line === undefined && pathStr) {
        const parts = pathStr.split(".");
        while (parts.length > 0 && line === undefined) {
          parts.pop();
          line = lineMap.get(parts.join("."));
        }
      }

      const resolvedLine = line ?? 1;
      const code = classifyZodIssueCode(issue);
      const locationPrefix = pathStr ? `${pathStr}: ` : "";
      const detail =
        issue.code === "unrecognized_keys" && Array.isArray(issue.keys)
          ? `Unknown key(s) ${issue.keys.map((k) => `"${k}"`).join(", ")}`
          : issue.message;

      const msg = `${locationPrefix}${detail} (line ${resolvedLine})`;
      errors.push(msg);
      validationErrors.push({
        file: filePath,
        line: resolvedLine,
        message: `${locationPrefix}${detail}`,
        code,
      });
    }

    return {
      valid: false,
      config: null,
      errors,
      validationErrors,
    };
  }

  return {
    valid: true,
    config: normalizeParsedYamlConfig(result.data),
    errors: [],
    validationErrors: [],
  };
}

/**
 * Validates `.secureflow.yml` content and returns CLI `ValidationError[]` entries with line numbers.
 */
export function validateSecureFlowYaml(
  content: string,
  filePath = SECUREFLOW_YAML_FILE,
): YamlValidationError[] {
  return parseSecureFlowYaml(content, filePath).validationErrors;
}
