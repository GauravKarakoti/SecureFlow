import { z } from "zod";

export * from "./rule-registry.js";

export const MAX_FILES_PER_REQUEST = 100;
export const MAX_FILE_CONTENT_LENGTH = 512 * 1024; // 512 KB
export const MAX_PATH_LENGTH = 1024;

/**
 * Maximum allowed HTTP request body size (10 MB aggregate limit).
 * Bounds in-memory body buffering for unauthenticated CLI scan requests (#1103).
 */
export const MAX_SCAN_REQUEST_BYTES = 10 * 1024 * 1024;

export const stagedFileForAiScanSchema = z.object({
  path: z
    .string({ message: "each file needs a non-empty string `path`" })
    .min(1, "each file needs a non-empty string `path`")
    .max(MAX_PATH_LENGTH, `each file path must not exceed ${MAX_PATH_LENGTH} characters`),
  content: z
    .string({ message: "each file needs a string `content`" })
    .max(
      MAX_FILE_CONTENT_LENGTH,
      `file content exceeds maximum size of ${MAX_FILE_CONTENT_LENGTH} characters`,
    ),
});

export type StagedFileForAiScan = z.infer<typeof stagedFileForAiScanSchema>;

export const findingSeveritySchema = z.enum(["LOW", "MEDIUM", "HIGH", "CRITICAL"]);
export type FindingSeverity = z.infer<typeof findingSeveritySchema>;

/**
 * Zod schema mirroring `ScanFinding` from src/lib/armor/scanner.ts.
 */
export const aiFindingSchema = z.object({
  type: z.string(),
  severity: findingSeveritySchema,
  description: z.string(),
  fileLocation: z.string(),
  codeSnippet: z.string(),
  lineStart: z.number().optional(),
  lineEnd: z.number().optional(),
  dynamicFingerprint: z.string().optional(),
  signatureVersion: z.string().optional(),
  matchedSignatures: z.array(z.string()).optional(),
  isZeroDay: z.boolean().optional(),
});

export type AiFinding = z.infer<typeof aiFindingSchema>;

export const cliScanRequestSchema = z.object({
  files: z
    .array(stagedFileForAiScanSchema)
    .min(1, `"files" array cannot be empty`)
    .max(
      MAX_FILES_PER_REQUEST,
      `"files" array cannot contain more than ${MAX_FILES_PER_REQUEST} files per request`,
    ),
  voice: z.boolean().optional(),
  summaryText: z.string().optional(),
});

export type CliScanRequest = z.infer<typeof cliScanRequestSchema>;

export const cliScanResponseSchema = z.object({
  findings: z.array(aiFindingSchema).default([]),
  audioBase64: z.string().optional(),
});

export type CliScanResponse = z.infer<typeof cliScanResponseSchema>;

export const SECUREFLOW_JSON_SCHEMA_ID = "https://secure-flow-six.vercel.app/schema.json";

export const GATE_LEVEL_VALUES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"] as const;
export type GateLevel = (typeof GATE_LEVEL_VALUES)[number];

export const gateLevelSchema = z
  .enum(["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"])
  .meta({ id: "GateLevel", description: "Severity gate level threshold." });

export const confidenceThresholdSchema = z
  .enum(["HIGH", "MEDIUM", "LOW"])
  .describe("Minimum finding confidence threshold.");

export const gateOverrideSchema = z
  .object({
    type: z
      .string()
      .min(1, "Override must have a non-empty string 'type'")
      .describe("Vulnerability type or category name to override (e.g. 'SECRET')."),
    blockOn: gateLevelSchema.optional(),
    blockAt: gateLevelSchema.optional(),
    reviewOn: gateLevelSchema.optional(),
    reviewAt: gateLevelSchema.optional(),
  })
  .strict();

export type GateOverrideConfig = z.infer<typeof gateOverrideSchema>;

export const gatePathRuleSchema = z
  .object({
    glob: z
      .string()
      .min(1, "Path rule must have a non-empty string 'glob'")
      .describe("Glob pattern matching repository paths (e.g. 'infra/**', 'tests/**')."),
    blockOn: gateLevelSchema.optional(),
    blockAt: gateLevelSchema.optional(),
    reviewOn: gateLevelSchema.optional(),
    reviewAt: gateLevelSchema.optional(),
  })
  .strict();

export type GatePathRuleConfig = z.infer<typeof gatePathRuleSchema>;

export const policyScopeRuleSchema = z
  .object({
    paths: z
      .array(z.string().min(1, "Path glob cannot be empty"))
      .min(1, "policyScopes entry must have at least one path")
      .describe("Glob patterns specifying which files or directories this policy rule applies to."),
    enable: z.array(z.string()).optional().describe("Policy names to enable for matched paths."),
    disable: z.array(z.string()).optional().describe("Policy names to disable for matched paths."),
  })
  .strict()
  .meta({
    id: "PolicyScopeRule",
    description: "Path-scoped policy rule enabling or disabling specific policies.",
  });

export type PolicyScopeConfig = z.infer<typeof policyScopeRuleSchema>;

export const ignoreSettingsSchema = z
  .object({
    includeDefaults: z
      .boolean()
      .optional()
      .describe("Whether to apply built-in default ignore patterns (default: true)."),
    forceInclude: z
      .array(z.string().min(1))
      .optional()
      .describe("Glob patterns to force-include in scanning, overriding default ignores."),
  })
  .strict();

export const scannerSettingsSchema = z
  .object({
    timeoutBudget: z
      .number()
      .int()
      .min(1)
      .optional()
      .describe("Total scan time budget in seconds before stopping with partial results."),
    timeoutBudgetSeconds: z
      .number()
      .int()
      .min(1)
      .optional()
      .describe("Alias for timeoutBudget in seconds."),
    requestTimeout: z
      .number()
      .int()
      .min(1)
      .optional()
      .describe("Per-request LLM timeout in seconds."),
    requestTimeoutSeconds: z
      .number()
      .int()
      .min(1)
      .optional()
      .describe("Alias for requestTimeout in seconds."),
    contextLines: z
      .number()
      .int()
      .min(0)
      .max(20)
      .optional()
      .describe("Number of surrounding context lines sent around diff hunks (0-20)."),
    verifyCritical: z
      .boolean()
      .optional()
      .describe("Enable second-pass LLM verification on CRITICAL findings."),
    verifyCriticalFindings: z.boolean().optional().describe("Alias for verifyCritical."),
    maxVerificationCalls: z
      .number()
      .int()
      .min(1)
      .max(20)
      .optional()
      .describe("Maximum number of verification calls per scan (1-20)."),
  })
  .strict();

export const gateConfigSchema = z
  .object({
    blockOn: gateLevelSchema.optional(),
    blockAt: gateLevelSchema.optional(),
    reviewOn: gateLevelSchema.optional(),
    reviewAt: gateLevelSchema.optional(),
    overrides: z.array(gateOverrideSchema).optional(),
    paths: z.array(gatePathRuleSchema).optional(),
    policyScopes: z.array(policyScopeRuleSchema).optional(),
    includeDefaults: z
      .boolean()
      .optional()
      .describe("Whether to apply built-in default ignore patterns (default: true)."),
    forceInclude: z
      .array(z.string().min(1))
      .optional()
      .describe("Glob patterns to force-include in scanning, overriding default ignores."),
    timeoutBudget: z
      .number()
      .int()
      .min(1)
      .optional()
      .describe("Total scan time budget in seconds before partial completion."),
    timeoutBudgetSeconds: z.number().int().min(1).optional(),
    requestTimeout: z.number().int().min(1).optional(),
    requestTimeoutSeconds: z.number().int().min(1).optional(),
    skipDrafts: z
      .boolean()
      .optional()
      .describe("Skip security scans on draft pull requests until ready_for_review."),
    skipAuthors: z
      .array(z.string().min(1))
      .optional()
      .describe("PR author logins or wildcard patterns (e.g. 'dependabot[bot]') to skip."),
    skipLabelEnabled: z.boolean().optional(),
    skipLabels: z.array(z.string().min(1)).optional(),
    skipLabel: z.string().min(1).optional(),
    contextLines: z.number().int().min(0).max(20).optional(),
    minCommentConfidence: confidenceThresholdSchema.optional(),
    minConfidence: confidenceThresholdSchema.optional(),
    filterBlocking: z.boolean().optional(),
    verifyCritical: z.boolean().optional(),
    verifyCriticalFindings: z.boolean().optional(),
    maxVerificationCalls: z.number().int().min(1).max(20).optional(),
    postMergeScan: z.boolean().optional(),
    presets: z.union([z.array(z.string().min(1)), z.record(z.string(), z.boolean())]).optional(),
    commentOnClean: z.boolean().optional(),
  })
  .strict();

export type GateConfigSchema = z.infer<typeof gateConfigSchema>;

export const customRuleContractSchema = z
  .object({
    id: z.string().min(1, "Rule must have a non-empty string 'id'"),
    pattern: z.string().min(1, "Rule must have a non-empty string 'pattern'"),
    regex: z.string().min(1).optional(),
    globs: z.union([z.string().min(1), z.array(z.string().min(1))]).optional(),
    fileGlobs: z.union([z.string().min(1), z.array(z.string().min(1))]).optional(),
    paths: z.union([z.string().min(1), z.array(z.string().min(1))]).optional(),
    severity: z.enum(["CRITICAL", "HIGH", "MEDIUM", "LOW"]),
    message: z.string().min(1, "Rule must have a non-empty string 'message'"),
    description: z.string().min(1).optional(),
    flags: z.string().optional(),
    timeoutMs: z.number().int().positive().optional(),
    helpUrl: z
      .string()
      .trim()
      .min(1)
      .refine((url) => url.startsWith("https://"), {
        message: "Policy helpUrl must use https:// protocol",
      })
      .optional(),
    guidance: z.string().trim().min(1).optional(),
  })
  .strict()
  .meta({
    id: "CustomRule",
    description: "Custom project-specific regex rule evaluated against file contents.",
  });

export type CustomRuleContractSchema = z.infer<typeof customRuleContractSchema>;

export const secureFlowConfigSchema = z
  .object({
    $schema: z
      .string()
      .optional()
      .describe("URI of the JSON Schema for validation and editor autocompletion."),
    $comment: z
      .string()
      .optional()
      .describe("Optional comment or documentation explaining this configuration."),
    gate: gateConfigSchema
      .optional()
      .describe("Security gate thresholds, path rules, and overrides for PR scans."),
    policyScopes: z
      .array(policyScopeRuleSchema)
      .optional()
      .describe("Path-scoped policy rules enabling or disabling checks for specific directories."),
    rules: z
      .array(customRuleContractSchema)
      .optional()
      .describe("Custom project-specific regex security rules."),
    customRules: z.array(customRuleContractSchema).optional().describe("Alias for rules."),
    ignore: ignoreSettingsSchema.optional().describe("Ignore settings and overrides."),
    scanner: scannerSettingsSchema.optional().describe("Scanner timeout and context settings."),
    includeDefaults: z.boolean().optional(),
    forceInclude: z.array(z.string().min(1)).optional(),
    timeoutBudget: z.number().int().min(1).optional(),
    timeoutBudgetSeconds: z.number().int().min(1).optional(),
    requestTimeout: z.number().int().min(1).optional(),
    requestTimeoutSeconds: z.number().int().min(1).optional(),
    skipDrafts: z.boolean().optional(),
    skipAuthors: z.array(z.string().min(1)).optional(),
    skipLabelEnabled: z.boolean().optional(),
    skipLabels: z.array(z.string().min(1)).optional(),
    skipLabel: z.string().min(1).optional(),
    contextLines: z.number().int().min(0).max(20).optional(),
    minCommentConfidence: confidenceThresholdSchema.optional(),
    minConfidence: confidenceThresholdSchema.optional(),
    filterBlocking: z.boolean().optional(),
    verifyCritical: z.boolean().optional(),
    verifyCriticalFindings: z.boolean().optional(),
    maxVerificationCalls: z.number().int().min(1).max(20).optional(),
    postMergeScan: z.boolean().optional(),
    presets: z.union([z.array(z.string().min(1)), z.record(z.string(), z.boolean())]).optional(),
    commentOnClean: z.boolean().optional(),
  })
  .strict();

export type SecureFlowConfigSchema = z.infer<typeof secureFlowConfigSchema>;

/**
 * Generates the Draft-07 JSON Schema for `.secureflow.json` directly from
 * `secureFlowConfigSchema` so editor validation and runtime validation stay in sync (#2722).
 */
export function generateSecureFlowJsonSchema(): Record<string, unknown> {
  const raw = z.toJSONSchema(secureFlowConfigSchema, {
    target: "draft-07",
    unrepresentable: "any",
  }) as Record<string, unknown>;
  const { $schema: draftSchema, ...rest } = raw;

  return {
    $schema:
      typeof draftSchema === "string" ? draftSchema : "http://json-schema.org/draft-07/schema#",
    $id: SECUREFLOW_JSON_SCHEMA_ID,
    title: "SecureFlow Configuration Schema",
    description:
      "JSON Schema for SecureFlow configuration file (.secureflow.json) controlling security gate thresholds, path-specific rules, timeouts, and monorepo policy scopes.",
    ...rest,
  };
}

export interface ValidationError {
  file: string;
  line: number;
  column?: number | undefined;
  message: string;
  code:
    | "SYNTAX_ERROR"
    | "UNKNOWN_KEY"
    | "INVALID_SEVERITY"
    | "INVALID_GLOB"
    | "INVALID_TYPE"
    | "INVALID_EXPIRY"
    | "UNKNOWN_SECTION"
    | "FILE_NOT_FOUND";
}

export interface FileValidationResult {
  file: string;
  exists: boolean;
  valid: boolean;
  errors: ValidationError[];
}

export interface ConfigValidationReport {
  valid: boolean;
  files: Record<string, FileValidationResult>;
  allErrors: ValidationError[];
}

/**
 * Strips single-line (//) and multi-line (/* *\/) comments from JSON text,
 * replacing non-newline comment characters with whitespace to preserve line numbers and columns.
 */
export function stripJsonComments(text: string): string {
  let out = "";
  let inString = false;
  let inSingleComment = false;
  let inMultiComment = false;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    const next = i + 1 < text.length ? text[i + 1]! : "";

    if (inSingleComment) {
      if (ch === "\n" || ch === "\r") {
        inSingleComment = false;
        out += ch;
      } else {
        out += " ";
      }
      continue;
    }

    if (inMultiComment) {
      if (ch === "*" && next === "/") {
        inMultiComment = false;
        out += "  ";
        i++;
      } else {
        out += ch === "\n" || ch === "\r" ? ch : " ";
      }
      continue;
    }

    if (inString) {
      out += ch;
      if (ch === "\\" && next) {
        out += next;
        i++;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }

    if (ch === '"') {
      inString = true;
      out += ch;
      continue;
    }

    if (ch === "/" && next === "/") {
      inSingleComment = true;
      out += "  ";
      i++;
      continue;
    }

    if (ch === "/" && next === "*") {
      inMultiComment = true;
      out += "  ";
      i++;
      continue;
    }

    out += ch;
  }

  return out;
}

/**
 * Validates whether a glob pattern is valid and can be safely compiled into a regular expression.
 */
export function isValidGlob(glob: unknown): glob is string {
  if (typeof glob !== "string") return false;
  const trimmed = glob.trim();
  if (trimmed.length === 0) return false;
  if (trimmed.includes("\0")) return false;

  // Unclosed bracket or brace checks
  let inBracket = false;
  let inBrace = false;
  for (let i = 0; i < trimmed.length; i++) {
    const c = trimmed[i];
    if (c === "\\") {
      i++;
      continue;
    }
    if (c === "[") {
      if (inBracket) return false; // nested unclosed bracket
      inBracket = true;
    } else if (c === "]") {
      if (!inBracket) return false; // unmatched closing bracket
      inBracket = false;
    } else if (c === "{") {
      if (inBrace) return false;
      inBrace = true;
    } else if (c === "}") {
      if (!inBrace) return false;
      inBrace = false;
    }
  }
  if (inBracket || inBrace) return false;

  // Cannot contain triple asterisks
  if (trimmed.includes("***")) return false;

  return true;
}

/**
 * AST Node structure for parsed JSON with source locations.
 */
export interface JsonSourceNode {
  type: "object" | "array" | "string" | "number" | "boolean" | "null";
  line: number;
  column: number;
  value?: any;
  properties?:
    | {
        key: string;
        keyLine: number;
        keyColumn: number;
        valueNode: JsonSourceNode;
      }[]
    | undefined;
  items?: JsonSourceNode[] | undefined;
}

/**
 * Parses JSON (supporting single-line and multi-line comments) while tracking exact
 * line and column numbers for all keys and values.
 */
export function parseJsonWithSourceMap(
  content: string,
  filePath = ".secureflow.json",
): { root: JsonSourceNode | null; errors: ValidationError[] } {
  const errors: ValidationError[] = [];
  let index = 0;
  let line = 1;
  let column = 1;

  function advance() {
    const ch = content[index];
    index++;
    if (ch === "\n") {
      line++;
      column = 1;
    } else {
      column++;
    }
    return ch;
  }

  function peek() {
    return content[index];
  }

  function skipWhitespaceAndComments() {
    while (index < content.length) {
      const ch = content[index];
      const next = index + 1 < content.length ? content[index + 1] : "";

      if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r") {
        advance();
        continue;
      }

      if (ch === "/" && next === "/") {
        advance();
        advance();
        while (index < content.length && content[index] !== "\n" && content[index] !== "\r") {
          advance();
        }
        continue;
      }

      if (ch === "/" && next === "*") {
        advance();
        advance();
        while (index < content.length) {
          if (content[index] === "*" && index + 1 < content.length && content[index + 1] === "/") {
            advance();
            advance();
            break;
          }
          advance();
        }
        continue;
      }

      break;
    }
  }

  function parseString(): { value: string; line: number; column: number } | null {
    const startLine = line;
    const startCol = column;
    if (peek() !== '"') return null;
    advance(); // skip opening quote

    let result = "";
    while (index < content.length) {
      const ch = advance();
      if (ch === '"') {
        return { value: result, line: startLine, column: startCol };
      }
      if (ch === "\\") {
        if (index >= content.length) break;
        const esc = advance();
        switch (esc) {
          case '"':
            result += '"';
            break;
          case "\\":
            result += "\\";
            break;
          case "/":
            result += "/";
            break;
          case "b":
            result += "\b";
            break;
          case "f":
            result += "\f";
            break;
          case "n":
            result += "\n";
            break;
          case "r":
            result += "\r";
            break;
          case "t":
            result += "\t";
            break;
          case "u": {
            const hex = content.slice(index, index + 4);
            if (hex.length === 4 && /^[0-9a-fA-F]{4}$/.test(hex)) {
              for (let k = 0; k < 4; k++) advance();
              result += String.fromCharCode(parseInt(hex, 16));
            } else {
              result += "\\u";
            }
            break;
          }
          default:
            result += esc;
        }
      } else {
        result += ch;
      }
    }

    errors.push({
      file: filePath,
      line: startLine,
      column: startCol,
      message: "Unterminated string literal in JSON",
      code: "SYNTAX_ERROR",
    });
    return null;
  }

  function parseNumber(): JsonSourceNode | null {
    const startLine = line;
    const startCol = column;
    const numRegex = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/;
    const slice = content.slice(index);
    const match = slice.match(numRegex);
    if (!match || match.index !== 0) return null;

    const numStr = match[0];
    for (let i = 0; i < numStr.length; i++) advance();
    return {
      type: "number",
      line: startLine,
      column: startCol,
      value: Number(numStr),
    };
  }

  function parseValue(): JsonSourceNode | null {
    skipWhitespaceAndComments();
    if (index >= content.length) return null;

    const startLine = line;
    const startCol = column;
    const ch = peek();
    if (!ch) return null;

    if (ch === "{") return parseObject();
    if (ch === "[") return parseArray();

    if (ch === '"') {
      const str = parseString();
      if (!str) return null;
      return {
        type: "string",
        line: str.line,
        column: str.column,
        value: str.value,
      };
    }

    if (ch === "-" || (ch >= "0" && ch <= "9")) {
      return parseNumber();
    }

    if (content.startsWith("true", index)) {
      for (let k = 0; k < 4; k++) advance();
      return { type: "boolean", line: startLine, column: startCol, value: true };
    }

    if (content.startsWith("false", index)) {
      for (let k = 0; k < 5; k++) advance();
      return { type: "boolean", line: startLine, column: startCol, value: false };
    }

    if (content.startsWith("null", index)) {
      for (let k = 0; k < 4; k++) advance();
      return { type: "null", line: startLine, column: startCol, value: null };
    }

    errors.push({
      file: filePath,
      line: startLine,
      column: startCol,
      message: `Unexpected token '${ch}' in JSON`,
      code: "SYNTAX_ERROR",
    });
    advance();
    return null;
  }

  function parseObject(): JsonSourceNode | null {
    const startLine = line;
    const startCol = column;
    advance(); // skip '{'
    const properties: NonNullable<JsonSourceNode["properties"]> = [];

    skipWhitespaceAndComments();
    if (peek() === "}") {
      advance();
      return { type: "object", line: startLine, column: startCol, properties };
    }

    while (index < content.length) {
      skipWhitespaceAndComments();
      if (peek() === "}") {
        advance();
        break;
      }

      const keyStr = parseString();
      if (!keyStr) {
        errors.push({
          file: filePath,
          line,
          column,
          message: "Expected string key in JSON object",
          code: "SYNTAX_ERROR",
        });
        break;
      }

      skipWhitespaceAndComments();
      if (peek() !== ":") {
        errors.push({
          file: filePath,
          line,
          column,
          message: `Expected ':' after key "${keyStr.value}"`,
          code: "SYNTAX_ERROR",
        });
        break;
      }
      advance(); // skip ':'

      const val = parseValue();
      if (!val) {
        errors.push({
          file: filePath,
          line,
          column,
          message: `Expected value for key "${keyStr.value}"`,
          code: "SYNTAX_ERROR",
        });
        break;
      }

      properties.push({
        key: keyStr.value,
        keyLine: keyStr.line,
        keyColumn: keyStr.column,
        valueNode: val,
      });

      skipWhitespaceAndComments();
      if (peek() === ",") {
        advance();
        skipWhitespaceAndComments();
        if (peek() === "}") {
          advance();
          break;
        }
      } else if (peek() === "}") {
        advance();
        break;
      } else {
        errors.push({
          file: filePath,
          line,
          column,
          message: "Expected ',' or '}' in JSON object",
          code: "SYNTAX_ERROR",
        });
        break;
      }
    }

    return { type: "object", line: startLine, column: startCol, properties };
  }

  function parseArray(): JsonSourceNode | null {
    const startLine = line;
    const startCol = column;
    advance(); // skip '['
    const items: JsonSourceNode[] = [];

    skipWhitespaceAndComments();
    if (peek() === "]") {
      advance();
      return { type: "array", line: startLine, column: startCol, items };
    }

    while (index < content.length) {
      skipWhitespaceAndComments();
      if (peek() === "]") {
        advance();
        break;
      }

      const item = parseValue();
      if (!item) break;
      items.push(item);

      skipWhitespaceAndComments();
      if (peek() === ",") {
        advance();
        skipWhitespaceAndComments();
        if (peek() === "]") {
          advance();
          break;
        }
      } else if (peek() === "]") {
        advance();
        break;
      } else {
        errors.push({
          file: filePath,
          line,
          column,
          message: "Expected ',' or ']' in JSON array",
          code: "SYNTAX_ERROR",
        });
        break;
      }
    }

    return { type: "array", line: startLine, column: startCol, items };
  }

  skipWhitespaceAndComments();
  const root = parseValue();
  skipWhitespaceAndComments();

  if (index < content.length && errors.length === 0) {
    errors.push({
      file: filePath,
      line,
      column,
      message: `Unexpected trailing token '${peek()}' after top-level JSON value`,
      code: "SYNTAX_ERROR",
    });
  }

  return { root, errors };
}

/**
 * Validates a `.secureflow.json` configuration file string, reporting all unknown keys,
 * invalid severities, and invalid globs with exact line numbers.
 */
export function validateSecureFlowJson(
  content: string,
  filePath = ".secureflow.json",
): ValidationError[] {
  const { root, errors } = parseJsonWithSourceMap(content, filePath);
  if (errors.length > 0 || !root) {
    return errors;
  }

  if (root.type !== "object" || !root.properties) {
    errors.push({
      file: filePath,
      line: root.line,
      column: root.column,
      message: `Top-level value in ${filePath} must be an object`,
      code: "INVALID_TYPE",
    });
    return errors;
  }

  const allowedRootKeys = new Set(Object.keys(secureFlowConfigSchema.shape));

  for (const prop of root.properties) {
    if (!allowedRootKeys.has(prop.key)) {
      errors.push({
        file: filePath,
        line: prop.keyLine,
        column: prop.keyColumn,
        message: `Unknown key "${prop.key}" at root level. Allowed keys: gate, policyScopes, rules, customRules, commentOnClean, $schema, $comment`,
        code: "UNKNOWN_KEY",
      });
      continue;
    }

    if (prop.key === "gate") {
      validateGateNode(prop.valueNode, filePath, errors);
    } else if (prop.key === "policyScopes") {
      validatePolicyScopesNode(prop.valueNode, filePath, "policyScopes", errors);
    } else if (prop.key === "rules" || prop.key === "customRules") {
      validateRulesNode(prop.valueNode, filePath, errors);
    } else if (prop.key === "commentOnClean" && prop.valueNode.type !== "boolean") {
      errors.push({
        file: filePath,
        line: prop.valueNode.line,
        column: prop.valueNode.column,
        message: `'commentOnClean' must be a boolean`,
        code: "INVALID_TYPE",
      });
    }
  }

  return errors;
}

function validateRulesNode(
  node: JsonSourceNode,
  filePath: string,
  errors: ValidationError[],
): void {
  if (node.type !== "array" || !node.items) {
    errors.push({
      file: filePath,
      line: node.line,
      column: node.column,
      message: `'rules' must be an array of rule objects`,
      code: "INVALID_TYPE",
    });
    return;
  }

  const allowedRuleKeys = new Set(Object.keys(customRuleContractSchema.shape));

  const seenIds = new Set<string>();

  for (const item of node.items) {
    if (item.type !== "object" || !item.properties) {
      errors.push({
        file: filePath,
        line: item.line,
        column: item.column,
        message: `Each rule entry must be an object`,
        code: "INVALID_TYPE",
      });
      continue;
    }

    const propMap = new Map<string, JsonSourceNode>();
    for (const p of item.properties) {
      if (!allowedRuleKeys.has(p.key)) {
        errors.push({
          file: filePath,
          line: p.keyLine,
          column: p.keyColumn,
          message: `Unknown key "${p.key}" in custom rule. Allowed keys: id, pattern, globs, fileGlobs, paths, severity, message, description, flags, timeoutMs, helpUrl, guidance`,
          code: "UNKNOWN_KEY",
        });
      }
      propMap.set(p.key, p.valueNode);
    }

    // Check ID
    const idNode = propMap.get("id");
    if (!idNode) {
      errors.push({
        file: filePath,
        line: item.line,
        column: item.column,
        message: `Custom rule is missing required "id" field`,
        code: "UNKNOWN_SECTION",
      });
    } else if (idNode.type !== "string" || !String(idNode.value).trim()) {
      errors.push({
        file: filePath,
        line: idNode.line,
        column: idNode.column,
        message: `Rule "id" must be a non-empty string`,
        code: "INVALID_TYPE",
      });
    } else {
      const idVal = String(idNode.value).trim();
      if (seenIds.has(idVal)) {
        errors.push({
          file: filePath,
          line: idNode.line,
          column: idNode.column,
          message: `Duplicate custom rule id "${idVal}"`,
          code: "SYNTAX_ERROR",
        });
      }
      seenIds.add(idVal);
    }

    // Check Pattern
    const patternNode = propMap.get("pattern") ?? propMap.get("regex");
    if (!patternNode) {
      errors.push({
        file: filePath,
        line: item.line,
        column: item.column,
        message: `Custom rule is missing required "pattern" field`,
        code: "UNKNOWN_SECTION",
      });
    } else if (patternNode.type !== "string" || !String(patternNode.value).trim()) {
      errors.push({
        file: filePath,
        line: patternNode.line,
        column: patternNode.column,
        message: `Rule "pattern" must be a non-empty string`,
        code: "INVALID_TYPE",
      });
    } else {
      try {
        new RegExp(String(patternNode.value).trim());
      } catch (err: any) {
        errors.push({
          file: filePath,
          line: patternNode.line,
          column: patternNode.column,
          message: `Invalid regex pattern "${patternNode.value}": ${err?.message || String(err)}`,
          code: "SYNTAX_ERROR",
        });
      }
    }

    // Check Severity
    const severityNode = propMap.get("severity");
    if (!severityNode) {
      errors.push({
        file: filePath,
        line: item.line,
        column: item.column,
        message: `Custom rule is missing required "severity" field`,
        code: "UNKNOWN_SECTION",
      });
    } else if (severityNode.type !== "string") {
      errors.push({
        file: filePath,
        line: severityNode.line,
        column: severityNode.column,
        message: `"severity" must be a string. Expected one of: CRITICAL, HIGH, MEDIUM, LOW`,
        code: "INVALID_SEVERITY",
      });
    } else {
      const upper = String(severityNode.value).trim().toUpperCase();
      if (!["CRITICAL", "HIGH", "MEDIUM", "LOW"].includes(upper)) {
        errors.push({
          file: filePath,
          line: severityNode.line,
          column: severityNode.column,
          message: `Invalid severity "${severityNode.value}". Expected one of: CRITICAL, HIGH, MEDIUM, LOW`,
          code: "INVALID_SEVERITY",
        });
      }
    }

    // Check Message
    const messageNode = propMap.get("message") ?? propMap.get("description");
    if (!messageNode) {
      errors.push({
        file: filePath,
        line: item.line,
        column: item.column,
        message: `Custom rule is missing required "message" field`,
        code: "UNKNOWN_SECTION",
      });
    } else if (messageNode.type !== "string" || !String(messageNode.value).trim()) {
      errors.push({
        file: filePath,
        line: messageNode.line,
        column: messageNode.column,
        message: `Rule "message" must be a non-empty string`,
        code: "INVALID_TYPE",
      });
    }

    // Check Globs
    const globsNode = propMap.get("globs") ?? propMap.get("fileGlobs") ?? propMap.get("paths");
    if (globsNode) {
      if (globsNode.type === "string") {
        if (!isValidGlob(String(globsNode.value).trim())) {
          errors.push({
            file: filePath,
            line: globsNode.line,
            column: globsNode.column,
            message: `Invalid file glob pattern "${globsNode.value}"`,
            code: "INVALID_GLOB",
          });
        }
      } else if (globsNode.type === "array" && globsNode.items) {
        for (const g of globsNode.items) {
          if (g.type !== "string" || !isValidGlob(String(g.value).trim())) {
            errors.push({
              file: filePath,
              line: g.line,
              column: g.column,
              message: `Invalid file glob pattern "${g.value}"`,
              code: "INVALID_GLOB",
            });
          }
        }
      } else {
        errors.push({
          file: filePath,
          line: globsNode.line,
          column: globsNode.column,
          message: `"globs" must be a string or array of strings`,
          code: "INVALID_TYPE",
        });
      }
    }

    // Check helpUrl
    const helpUrlNode = propMap.get("helpUrl");
    if (helpUrlNode) {
      if (helpUrlNode.type !== "string") {
        errors.push({
          file: filePath,
          line: helpUrlNode.line,
          column: helpUrlNode.column,
          message: `Rule "helpUrl" must be a string`,
          code: "INVALID_TYPE",
        });
      } else {
        const urlStr = String(helpUrlNode.value).trim();
        if (!urlStr.startsWith("https://")) {
          errors.push({
            file: filePath,
            line: helpUrlNode.line,
            column: helpUrlNode.column,
            message: `Custom rule "helpUrl" must use https:// protocol (got '${urlStr}')`,
            code: "INVALID_TYPE",
          });
        }
      }
    }
  }
}

function validateSeverityValue(
  node: JsonSourceNode,
  fieldName: string,
  filePath: string,
  errors: ValidationError[],
): void {
  if (node.type !== "string") {
    errors.push({
      file: filePath,
      line: node.line,
      column: node.column,
      message: `"${fieldName}" must be a string. Expected one of: CRITICAL, HIGH, MEDIUM, LOW, NONE`,
      code: "INVALID_SEVERITY",
    });
    return;
  }

  const upper = (node.value as string).trim().toUpperCase();
  if (!GATE_LEVEL_VALUES.includes(upper as GateLevel)) {
    errors.push({
      file: filePath,
      line: node.line,
      column: node.column,
      message: `Invalid severity "${node.value}" for "${fieldName}". Expected one of: CRITICAL, HIGH, MEDIUM, LOW, NONE`,
      code: "INVALID_SEVERITY",
    });
  }
}

function validateGateNode(
  gateNode: JsonSourceNode,
  filePath: string,
  errors: ValidationError[],
): void {
  if (gateNode.type !== "object" || !gateNode.properties) {
    errors.push({
      file: filePath,
      line: gateNode.line,
      column: gateNode.column,
      message: `'gate' must be an object`,
      code: "INVALID_TYPE",
    });
    return;
  }

  const allowedGateKeys = new Set(Object.keys(gateConfigSchema.shape));

  for (const prop of gateNode.properties) {
    if (!allowedGateKeys.has(prop.key)) {
      errors.push({
        file: filePath,
        line: prop.keyLine,
        column: prop.keyColumn,
        message: `Unknown key "${prop.key}" in "gate". Allowed keys: blockOn, reviewOn, overrides, paths, policyScopes, commentOnClean`,
        code: "UNKNOWN_KEY",
      });
      continue;
    }

    if (
      prop.key === "blockOn" ||
      prop.key === "blockAt" ||
      prop.key === "reviewOn" ||
      prop.key === "reviewAt"
    ) {
      validateSeverityValue(prop.valueNode, `gate.${prop.key}`, filePath, errors);
    } else if (prop.key === "overrides") {
      validateOverridesNode(prop.valueNode, filePath, errors);
    } else if (prop.key === "paths") {
      validatePathsNode(prop.valueNode, filePath, errors);
    } else if (prop.key === "policyScopes") {
      validatePolicyScopesNode(prop.valueNode, filePath, "gate.policyScopes", errors);
    } else if (prop.key === "commentOnClean" && prop.valueNode.type !== "boolean") {
      errors.push({
        file: filePath,
        line: prop.valueNode.line,
        column: prop.valueNode.column,
        message: `'gate.commentOnClean' must be a boolean`,
        code: "INVALID_TYPE",
      });
    }
  }
}

function validateOverridesNode(
  node: JsonSourceNode,
  filePath: string,
  errors: ValidationError[],
): void {
  if (node.type !== "array" || !node.items) {
    errors.push({
      file: filePath,
      line: node.line,
      column: node.column,
      message: `'gate.overrides' must be an array`,
      code: "INVALID_TYPE",
    });
    return;
  }

  const allowedOverrideKeys = new Set(Object.keys(gateOverrideSchema.shape));

  node.items.forEach((item, index) => {
    if (item.type !== "object" || !item.properties) {
      errors.push({
        file: filePath,
        line: item.line,
        column: item.column,
        message: `gate.overrides[${index}] must be an object`,
        code: "INVALID_TYPE",
      });
      return;
    }

    let hasType = false;
    for (const prop of item.properties) {
      if (!allowedOverrideKeys.has(prop.key)) {
        errors.push({
          file: filePath,
          line: prop.keyLine,
          column: prop.keyColumn,
          message: `Unknown key "${prop.key}" in gate.overrides[${index}]`,
          code: "UNKNOWN_KEY",
        });
        continue;
      }

      if (prop.key === "type") {
        hasType = true;
        if (prop.valueNode.type !== "string" || !prop.valueNode.value?.trim()) {
          errors.push({
            file: filePath,
            line: prop.valueNode.line,
            column: prop.valueNode.column,
            message: `gate.overrides[${index}].type must be a non-empty string`,
            code: "INVALID_TYPE",
          });
        }
      } else {
        validateSeverityValue(
          prop.valueNode,
          `gate.overrides[${index}].${prop.key}`,
          filePath,
          errors,
        );
      }
    }

    if (!hasType) {
      errors.push({
        file: filePath,
        line: item.line,
        column: item.column,
        message: `gate.overrides[${index}] is missing required field 'type'`,
        code: "INVALID_TYPE",
      });
    }
  });
}

function validatePathsNode(
  node: JsonSourceNode,
  filePath: string,
  errors: ValidationError[],
): void {
  if (node.type !== "array" || !node.items) {
    errors.push({
      file: filePath,
      line: node.line,
      column: node.column,
      message: `'gate.paths' must be an array`,
      code: "INVALID_TYPE",
    });
    return;
  }

  const allowedPathKeys = new Set(["glob", "blockOn", "blockAt", "reviewOn", "reviewAt"]);

  node.items.forEach((item, index) => {
    if (item.type !== "object" || !item.properties) {
      errors.push({
        file: filePath,
        line: item.line,
        column: item.column,
        message: `gate.paths[${index}] must be an object`,
        code: "INVALID_TYPE",
      });
      return;
    }

    let hasGlob = false;
    for (const prop of item.properties) {
      if (!allowedPathKeys.has(prop.key)) {
        errors.push({
          file: filePath,
          line: prop.keyLine,
          column: prop.keyColumn,
          message: `Unknown key "${prop.key}" in gate.paths[${index}]`,
          code: "UNKNOWN_KEY",
        });
        continue;
      }

      if (prop.key === "glob") {
        hasGlob = true;
        if (prop.valueNode.type !== "string") {
          errors.push({
            file: filePath,
            line: prop.valueNode.line,
            column: prop.valueNode.column,
            message: `gate.paths[${index}].glob must be a string`,
            code: "INVALID_TYPE",
          });
        } else if (!isValidGlob(prop.valueNode.value)) {
          errors.push({
            file: filePath,
            line: prop.valueNode.line,
            column: prop.valueNode.column,
            message: `Invalid glob pattern "${prop.valueNode.value}" in gate.paths[${index}].glob`,
            code: "INVALID_GLOB",
          });
        }
      } else {
        validateSeverityValue(prop.valueNode, `gate.paths[${index}].${prop.key}`, filePath, errors);
      }
    }

    if (!hasGlob) {
      errors.push({
        file: filePath,
        line: item.line,
        column: item.column,
        message: `gate.paths[${index}] is missing required field 'glob'`,
        code: "INVALID_TYPE",
      });
    }
  });
}

function validatePolicyScopesNode(
  node: JsonSourceNode,
  filePath: string,
  sectionName: string,
  errors: ValidationError[],
): void {
  if (node.type !== "array" || !node.items) {
    errors.push({
      file: filePath,
      line: node.line,
      column: node.column,
      message: `'${sectionName}' must be an array`,
      code: "INVALID_TYPE",
    });
    return;
  }

  const allowedScopeKeys = new Set(["paths", "enable", "disable"]);

  node.items.forEach((item, index) => {
    if (item.type !== "object" || !item.properties) {
      errors.push({
        file: filePath,
        line: item.line,
        column: item.column,
        message: `${sectionName}[${index}] must be an object`,
        code: "INVALID_TYPE",
      });
      return;
    }

    let hasPaths = false;
    for (const prop of item.properties) {
      if (!allowedScopeKeys.has(prop.key)) {
        errors.push({
          file: filePath,
          line: prop.keyLine,
          column: prop.keyColumn,
          message: `Unknown key "${prop.key}" in ${sectionName}[${index}]. Allowed keys: paths, enable, disable`,
          code: "UNKNOWN_KEY",
        });
        continue;
      }

      if (prop.key === "paths") {
        hasPaths = true;
        if (prop.valueNode.type !== "array" || !prop.valueNode.items) {
          errors.push({
            file: filePath,
            line: prop.valueNode.line,
            column: prop.valueNode.column,
            message: `${sectionName}[${index}].paths must be an array of glob strings`,
            code: "INVALID_TYPE",
          });
        } else if (prop.valueNode.items.length === 0) {
          errors.push({
            file: filePath,
            line: prop.valueNode.line,
            column: prop.valueNode.column,
            message: `${sectionName}[${index}].paths must contain at least one path pattern`,
            code: "INVALID_TYPE",
          });
        } else {
          prop.valueNode.items.forEach((pathItem, pIndex) => {
            if (pathItem.type !== "string") {
              errors.push({
                file: filePath,
                line: pathItem.line,
                column: pathItem.column,
                message: `${sectionName}[${index}].paths[${pIndex}] must be a string`,
                code: "INVALID_TYPE",
              });
            } else if (!isValidGlob(pathItem.value)) {
              errors.push({
                file: filePath,
                line: pathItem.line,
                column: pathItem.column,
                message: `Invalid glob pattern "${pathItem.value}" in ${sectionName}[${index}].paths[${pIndex}]`,
                code: "INVALID_GLOB",
              });
            }
          });
        }
      } else if (prop.key === "enable" || prop.key === "disable") {
        if (prop.valueNode.type !== "array" || !prop.valueNode.items) {
          errors.push({
            file: filePath,
            line: prop.valueNode.line,
            column: prop.valueNode.column,
            message: `${sectionName}[${index}].${prop.key} must be an array of policy names`,
            code: "INVALID_TYPE",
          });
        } else {
          prop.valueNode.items.forEach((itemNode, iIdx) => {
            if (itemNode.type !== "string") {
              errors.push({
                file: filePath,
                line: itemNode.line,
                column: itemNode.column,
                message: `${sectionName}[${index}].${prop.key}[${iIdx}] must be a string`,
                code: "INVALID_TYPE",
              });
            }
          });
        }
      }
    }

    if (!hasPaths) {
      errors.push({
        file: filePath,
        line: item.line,
        column: item.column,
        message: `${sectionName}[${index}] is missing required field 'paths'`,
        code: "INVALID_TYPE",
      });
    }
  });
}

/**
 * Validates a `.secureflowignore` file content line-by-line, reporting invalid globs,
 * unknown section headers, and malformed dates with exact line numbers.
 */
export function validateSecureFlowIgnore(
  content: string,
  filePath = ".secureflowignore",
): ValidationError[] {
  const errors: ValidationError[] = [];
  const lines = content.split(/\r?\n/);
  const allowedSections = new Set(["paths", "files", "placeholders", "mocks"]);

  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    const rawLine = lines[i]!;
    const trimmed = rawLine.trim();

    if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith("//")) {
      continue;
    }

    // Section header check
    if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
      const sectionName = trimmed.slice(1, -1).trim().toLowerCase();
      if (!allowedSections.has(sectionName)) {
        errors.push({
          file: filePath,
          line: lineNum,
          message: `Unknown section header "${trimmed}" in ${filePath}. Allowed sections: [paths], [files], [placeholders], [mocks]`,
          code: "UNKNOWN_SECTION",
        });
      }
      continue;
    }

    // JSON line support: {"pattern": "...", ...}
    if (trimmed.startsWith("{") && trimmed.endsWith("}")) {
      try {
        const parsed = JSON.parse(trimmed);
        const pattern = parsed.pattern ?? parsed.path ?? parsed.glob;
        if (!pattern || typeof pattern !== "string") {
          errors.push({
            file: filePath,
            line: lineNum,
            message: `JSON rule entry missing required 'pattern' in ${filePath}`,
            code: "INVALID_GLOB",
          });
        } else if (!isValidGlob(pattern)) {
          errors.push({
            file: filePath,
            line: lineNum,
            message: `Invalid glob pattern "${pattern}" in ${filePath}`,
            code: "INVALID_GLOB",
          });
        }

        const expires = parsed.expires ?? parsed.expiry;
        if (expires && !isValidExpiryDate(String(expires))) {
          errors.push({
            file: filePath,
            line: lineNum,
            message: `Invalid expiry date "${expires}" in ${filePath}. Expected YYYY-MM-DD`,
            code: "INVALID_EXPIRY",
          });
        }
      } catch (err) {
        errors.push({
          file: filePath,
          line: lineNum,
          message: `Invalid JSON entry on line in ${filePath}: ${err instanceof Error ? err.message : String(err)}`,
          code: "SYNTAX_ERROR",
        });
      }
      continue;
    }

    // Extract attributes and pattern
    let patternPart = trimmed;

    // Check expiry attribute: [expires=...]
    const expiresMatch = patternPart.match(/\[expires[:=]\s*([^\]]+)\]/i);
    if (expiresMatch && expiresMatch[1]) {
      const expStr = expiresMatch[1].trim();
      if (!isValidExpiryDate(expStr)) {
        errors.push({
          file: filePath,
          line: lineNum,
          message: `Invalid expiry date "${expStr}" in ${filePath}. Expected YYYY-MM-DD`,
          code: "INVALID_EXPIRY",
        });
      }
      patternPart = patternPart.replace(expiresMatch[0], " ").trim();
    }

    // Strip reason bracket: [reason=...]
    const reasonMatch = patternPart.match(/\[reason[:=]\s*([^\]]+)\]/i);
    if (reasonMatch) {
      patternPart = patternPart.replace(reasonMatch[0], " ").trim();
    }

    // Strip trailing comment: pattern # reason
    const commentIdx = patternPart.search(/\s+#/);
    if (commentIdx !== -1) {
      const comment = patternPart
        .slice(commentIdx)
        .replace(/^\s+#\s*/, "")
        .trim();
      const commentExpiryMatch = comment.match(/expires[:=]\s*(\S+)/i);
      if (commentExpiryMatch && commentExpiryMatch[1]) {
        const expStr = commentExpiryMatch[1].trim();
        if (!isValidExpiryDate(expStr)) {
          errors.push({
            file: filePath,
            line: lineNum,
            message: `Invalid expiry date "${expStr}" in ${filePath}. Expected YYYY-MM-DD`,
            code: "INVALID_EXPIRY",
          });
        }
      }
      patternPart = patternPart.slice(0, commentIdx).trim();
    }

    // Strip colon separator: pattern: reason
    const colonIdx = patternPart.indexOf(":");
    if (colonIdx > 0) {
      patternPart = patternPart.slice(0, colonIdx).trim();
    }

    // Validate the glob pattern
    if (!patternPart || !isValidGlob(patternPart)) {
      errors.push({
        file: filePath,
        line: lineNum,
        message: `Invalid glob pattern "${patternPart}" in ${filePath}`,
        code: "INVALID_GLOB",
      });
    }
  }

  return errors;
}

/**
 * Validates whether an expiry date string is a valid YYYY-MM-DD calendar date.
 */
export function isValidExpiryDate(dateStr: string): boolean {
  const trimmed = dateStr.trim();
  const ymdMatch = /^(\d{4})-(\d{2})-(\d{2})$/.exec(trimmed);
  if (!ymdMatch || !ymdMatch[1] || !ymdMatch[2] || !ymdMatch[3]) {
    const parsed = new Date(trimmed);
    return !isNaN(parsed.getTime());
  }

  const year = parseInt(ymdMatch[1], 10);
  const month = parseInt(ymdMatch[2], 10);
  const day = parseInt(ymdMatch[3], 10);

  if (month < 1 || month > 12 || day < 1 || day > 31) return false;

  const date = new Date(Date.UTC(year, month - 1, day));
  return (
    date.getUTCFullYear() === year && date.getUTCMonth() === month - 1 && date.getUTCDate() === day
  );
}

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
export type YamlBlockingSeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "NONE";

export interface NormalizedSecureFlowYamlConfig {
  version: 1;
  ignore: string[];
  minSeverity?: YamlMinSeverity | undefined;
  /** Minimum severity that blocks the PR check (from `minBlockingSeverity`, `blockingSeverity`, or `blockOn`). */
  minBlockingSeverity?: YamlBlockingSeverity | undefined;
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
const VALID_BLOCKING_SEVERITIES = new Set(["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"]);

const yamlSeveritySchema = z
  .string({
    message: "minSeverity must be one of CRITICAL, HIGH, MEDIUM, or LOW",
  })
  .transform((val) => val.trim().toUpperCase())
  .refine((val): val is YamlMinSeverity => VALID_SEVERITIES.has(val), {
    message: "Invalid minSeverity; expected one of CRITICAL, HIGH, MEDIUM, or LOW",
  });

const yamlBlockingSeveritySchema = z
  .string({
    message: "minBlockingSeverity must be one of CRITICAL, HIGH, MEDIUM, LOW, or NONE",
  })
  .transform((val) => val.trim().toUpperCase())
  .refine((val): val is YamlBlockingSeverity => VALID_BLOCKING_SEVERITIES.has(val), {
    message: "Invalid blocking severity; expected one of CRITICAL, HIGH, MEDIUM, LOW, or NONE",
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
    minBlockingSeverity: yamlBlockingSeveritySchema.optional(),
    blockingSeverity: yamlBlockingSeveritySchema.optional(),
    blockOn: yamlBlockingSeveritySchema.optional(),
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
  if (
    joined === "minSeverity" ||
    joined === "minBlockingSeverity" ||
    joined === "blockingSeverity" ||
    joined === "blockOn"
  ) {
    return "INVALID_SEVERITY";
  }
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

  const resolvedMinBlockingSeverity =
    parsed.minBlockingSeverity ?? parsed.blockingSeverity ?? parsed.blockOn;

  return {
    version: 1,
    ignore: Array.from(ignoreSet),
    ...(parsed.minSeverity !== undefined ? { minSeverity: parsed.minSeverity } : {}),
    ...(resolvedMinBlockingSeverity !== undefined
      ? { minBlockingSeverity: resolvedMinBlockingSeverity }
      : {}),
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
