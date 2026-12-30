import { z } from "zod";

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

/**
 * Canonical Deterministic Rule Registry (#2908).
 *
 * Single source of truth describing every registered deterministic rule across
 * SecureFlow's scanner engines and CLI, including:
 *   - Canonical rule ID
 *   - CWE identifier (or explicit "none")
 *   - Default severity
 *   - Supported languages / frameworks / targets
 *   - Supported `.secureflow.json` disable keys and `disabledRules` IDs
 */

export type RuleSeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

export const NO_CWE_VALUE = "none" as const;

export const RULES_LIST_SCHEMA_VERSION = "1.0" as const;

export interface RuleRegistryEntry {
  readonly id: string;
  readonly name: string;
  readonly family: string;
  readonly cwe: string;
  readonly defaultSeverity: RuleSeverity;
  readonly languages: readonly string[];
  readonly disableKeys: readonly string[];
  readonly description: string;
}

export interface RulesListJsonPayload {
  schemaVersion: typeof RULES_LIST_SCHEMA_VERSION;
  totalRules: number;
  configExamples: {
    disableRuleById: {
      rules: {
        disabledRules: string[];
      };
    };
    disableRuleFamily: {
      rules: Record<string, boolean>;
    };
  };
  rules: RuleRegistryEntry[];
}

export const DETERMINISTIC_RULE_REGISTRY: readonly RuleRegistryEntry[] = [
  // ── Pattern Rules (`src/lib/rules/pattern-rules.ts`) ────────────────────────
  {
    id: "SEC_PY_TLS_VERIFY_DISABLED",
    name: "Python TLS verification disabled",
    family: "patterns",
    cwe: "CWE-295",
    defaultSeverity: "CRITICAL",
    languages: ["python"],
    disableKeys: [
      'disabledRules: ["SEC_PY_TLS_VERIFY_DISABLED"]',
      "rules.patterns: false",
      "rules.patternRules: false",
    ],
    description:
      "Flags requests/HTTP clients disabling TLS certificate verification (`verify=False`, `_create_unverified_context`).",
  },
  {
    id: "SEC_PY_UNSAFE_YAML_LOAD",
    name: "Python unsafe yaml.load usage",
    family: "patterns",
    cwe: "CWE-502",
    defaultSeverity: "HIGH",
    languages: ["python"],
    disableKeys: [
      'disabledRules: ["SEC_PY_UNSAFE_YAML_LOAD"]',
      "rules.patterns: false",
      "rules.patternRules: false",
    ],
    description:
      "Flags `yaml.load()` calls missing a safe Loader (`SafeLoader`, `CSafeLoader`, or `BaseLoader`).",
  },
  {
    id: "SEC_PY_UNSAFE_PICKLE",
    name: "Python unsafe pickle deserialization",
    family: "patterns",
    cwe: "CWE-502",
    defaultSeverity: "CRITICAL",
    languages: ["python"],
    disableKeys: [
      'disabledRules: ["SEC_PY_UNSAFE_PICKLE"]',
      "rules.patterns: false",
      "rules.patternRules: false",
    ],
    description:
      "Flags `pickle.load()` / `pickle.loads()` deserialization sinks that can execute arbitrary code.",
  },
  {
    id: "SEC_PY_DEBUG_ENABLED",
    name: "Python debug mode enabled",
    family: "patterns",
    cwe: "CWE-489",
    defaultSeverity: "HIGH",
    languages: ["python", "flask", "django"],
    disableKeys: [
      'disabledRules: ["SEC_PY_DEBUG_ENABLED"]',
      "rules.patterns: false",
      "rules.patternRules: false",
    ],
    description: "Flags `DEBUG = True` or `app.run(debug=True)` in Python application settings.",
  },
  {
    id: "SEC_JS_TLS_REJECT_UNAUTHORIZED",
    name: "Node.js TLS rejectUnauthorized disabled",
    family: "patterns",
    cwe: "CWE-295",
    defaultSeverity: "CRITICAL",
    languages: ["javascript", "typescript", "node"],
    disableKeys: [
      'disabledRules: ["SEC_JS_TLS_REJECT_UNAUTHORIZED"]',
      "rules.patterns: false",
      "rules.patternRules: false",
    ],
    description:
      "Flags `rejectUnauthorized: false` and `NODE_TLS_REJECT_UNAUTHORIZED=0` disabling TLS verification.",
  },
  {
    id: "SEC_JS_EVAL_USAGE",
    name: "JavaScript dynamic code evaluation via eval()",
    family: "patterns",
    cwe: "CWE-95",
    defaultSeverity: "HIGH",
    languages: ["javascript", "typescript"],
    disableKeys: [
      'disabledRules: ["SEC_JS_EVAL_USAGE"]',
      "rules.patterns: false",
      "rules.patternRules: false",
    ],
    description:
      "Flags direct `eval(...)` calls that execute dynamically constructed code strings.",
  },
  {
    id: "SEC_JS_DANGEROUS_INNER_HTML",
    name: "Unsanitized innerHTML or dangerouslySetInnerHTML usage",
    family: "patterns",
    cwe: "CWE-79",
    defaultSeverity: "HIGH",
    languages: ["javascript", "typescript", "react"],
    disableKeys: [
      'disabledRules: ["SEC_JS_DANGEROUS_INNER_HTML"]',
      "rules.patterns: false",
      "rules.patternRules: false",
    ],
    description:
      "Flags assignments to `innerHTML` / `outerHTML` and React `dangerouslySetInnerHTML` sinks.",
  },
  {
    id: "SEC_SHELL_CHMOD_777",
    name: "Overly permissive chmod 777 permissions",
    family: "patterns",
    cwe: "CWE-732",
    defaultSeverity: "HIGH",
    languages: ["shell", "bash"],
    disableKeys: [
      'disabledRules: ["SEC_SHELL_CHMOD_777"]',
      "rules.patterns: false",
      "rules.patternRules: false",
    ],
    description: "Flags `chmod 777` commands granting world read/write/execute permissions.",
  },
  {
    id: "SEC_SHELL_CURL_PIPE_SH",
    name: "Remote script piping to shell execution",
    family: "patterns",
    cwe: "CWE-829",
    defaultSeverity: "CRITICAL",
    languages: ["shell", "bash"],
    disableKeys: [
      'disabledRules: ["SEC_SHELL_CURL_PIPE_SH"]',
      "rules.patterns: false",
      "rules.patternRules: false",
    ],
    description: "Flags piping `curl` or `wget` directly into `sh`, `bash`, `zsh`, or `dash`.",
  },

  // ── Prototype Pollution (`src/lib/rules/prototype-pollution-rules.ts`) ─────
  {
    id: "SEC_JS_PROTOTYPE_POLLUTION_DIRECT",
    name: "Direct prototype property manipulation",
    family: "prototypePollution",
    cwe: "CWE-1321",
    defaultSeverity: "CRITICAL",
    languages: ["javascript", "typescript"],
    disableKeys: ['disabledRules: ["SEC_JS_PROTOTYPE_POLLUTION_DIRECT"]', "rules.patterns: false"],
    description:
      "Flags direct writes to `__proto__`, `constructor.prototype`, or `Object.prototype`.",
  },
  {
    id: "SEC_JS_PROTOTYPE_POLLUTION_DYNAMIC_ASSIGN",
    name: "Unguarded dynamic property assignment",
    family: "prototypePollution",
    cwe: "CWE-1321",
    defaultSeverity: "HIGH",
    languages: ["javascript", "typescript"],
    disableKeys: [
      'disabledRules: ["SEC_JS_PROTOTYPE_POLLUTION_DYNAMIC_ASSIGN"]',
      "rules.patterns: false",
    ],
    description:
      "Flags `target[key] = source[key]` assignments lacking `__proto__` / `hasOwn` guards.",
  },
  {
    id: "SEC_JS_PROTOTYPE_POLLUTION_OBJECT_ASSIGN",
    name: "Unsafe Object.assign merge from untrusted input",
    family: "prototypePollution",
    cwe: "CWE-1321",
    defaultSeverity: "HIGH",
    languages: ["javascript", "typescript", "express"],
    disableKeys: [
      'disabledRules: ["SEC_JS_PROTOTYPE_POLLUTION_OBJECT_ASSIGN"]',
      "rules.patterns: false",
    ],
    description:
      "Flags `Object.assign()` merging request body, query, or user input directly into objects.",
  },

  // ── SSRF & Open Redirect ────────────────────────────────────────────────────
  {
    id: "SEC_SSRF",
    name: "Server-Side Request Forgery (SSRF)",
    family: "ssrf",
    cwe: "CWE-918",
    defaultSeverity: "HIGH",
    languages: ["javascript", "typescript", "python", "express", "flask", "django", "fastapi"],
    disableKeys: [
      'disabledRules: ["SEC_SSRF"]',
      'disabledRules: ["ssrf"]',
      'disabledRules: ["ssrfRules"]',
      "rules.ssrf: false",
      "rules.ssrfRules: false",
    ],
    description:
      "Flags outbound HTTP client calls (`fetch`, `axios`, `requests`, `httpx`, `urllib`) using unvalidated user-controlled URLs.",
  },
  {
    id: "SEC_OPEN_REDIRECT",
    name: "Unvalidated Open Redirect",
    family: "openRedirect",
    cwe: "CWE-601",
    defaultSeverity: "HIGH",
    languages: ["javascript", "typescript", "python", "express", "flask", "django", "fastapi"],
    disableKeys: [
      'disabledRules: ["SEC_OPEN_REDIRECT"]',
      'disabledRules: ["open-redirect"]',
      'disabledRules: ["openRedirect"]',
      "rules.openRedirect: false",
      "rules.openRedirectRules: false",
    ],
    description:
      "Flags HTTP redirects whose destination URL derives from request parameters or headers without validation.",
  },

  // ── CORS & Cookie Security (`src/lib/rules/cors-cookie-rules.ts`) ──────────
  {
    id: "SEC_CORS_WILDCARD_CREDENTIALS",
    name: "Wildcard CORS origin with credentials enabled",
    family: "corsCookie",
    cwe: "CWE-942",
    defaultSeverity: "HIGH",
    languages: ["javascript", "typescript", "python", "express", "flask", "django", "fastapi"],
    disableKeys: [
      'disabledRules: ["SEC_CORS_WILDCARD_CREDENTIALS"]',
      'disabledRules: ["cors"]',
      'disabledRules: ["cors-cookie"]',
      'disabledRules: ["corsCookie"]',
      'disabledRules: ["corsCookieRules"]',
      "rules.corsCookie: false",
      "rules.corsCookieRules: false",
      "rules.cors: false",
    ],
    description:
      "Flags `Access-Control-Allow-Origin: *` combined with `Access-Control-Allow-Credentials: true`.",
  },
  {
    id: "SEC_CORS_ORIGIN_REFLECTION",
    name: "Unvalidated CORS Origin header reflection",
    family: "corsCookie",
    cwe: "CWE-942",
    defaultSeverity: "HIGH",
    languages: ["javascript", "typescript", "python", "express", "flask", "django", "fastapi"],
    disableKeys: [
      'disabledRules: ["SEC_CORS_ORIGIN_REFLECTION"]',
      'disabledRules: ["cors"]',
      'disabledRules: ["cors-cookie"]',
      'disabledRules: ["corsCookie"]',
      "rules.corsCookie: false",
      "rules.cors: false",
    ],
    description:
      "Flags `cors({ origin: true })` or mirroring the incoming `Origin` header without an allowlist.",
  },
  {
    id: "SEC_COOKIE_MISSING_HTTPONLY",
    name: "Cookie missing HttpOnly attribute",
    family: "corsCookie",
    cwe: "CWE-1004",
    defaultSeverity: "HIGH",
    languages: ["javascript", "typescript", "python", "express", "flask", "django", "fastapi"],
    disableKeys: [
      'disabledRules: ["SEC_COOKIE_MISSING_HTTPONLY"]',
      'disabledRules: ["cors-cookie"]',
      'disabledRules: ["corsCookie"]',
      "rules.corsCookie: false",
    ],
    description:
      "Flags session or authentication cookies set with `httpOnly: false` or omitting `HttpOnly`.",
  },
  {
    id: "SEC_COOKIE_MISSING_SECURE",
    name: "Cookie missing Secure attribute",
    family: "corsCookie",
    cwe: "CWE-614",
    defaultSeverity: "HIGH",
    languages: ["javascript", "typescript", "python", "express", "flask", "django", "fastapi"],
    disableKeys: [
      'disabledRules: ["SEC_COOKIE_MISSING_SECURE"]',
      'disabledRules: ["cors-cookie"]',
      'disabledRules: ["corsCookie"]',
      "rules.corsCookie: false",
    ],
    description:
      "Flags sensitive cookies set with `secure: false` or omitting the `Secure` attribute.",
  },
  {
    id: "SEC_COOKIE_MISSING_SAMESITE",
    name: "Cookie missing SameSite attribute",
    family: "corsCookie",
    cwe: "CWE-1275",
    defaultSeverity: "MEDIUM",
    languages: ["javascript", "typescript", "python", "express", "flask", "django", "fastapi"],
    disableKeys: [
      'disabledRules: ["SEC_COOKIE_MISSING_SAMESITE"]',
      'disabledRules: ["cors-cookie"]',
      'disabledRules: ["corsCookie"]',
      "rules.corsCookie: false",
    ],
    description:
      "Flags cookies missing a restrictive `SameSite` attribute or setting `SameSite=None` carelessly.",
  },

  // ── Weak Cryptography (`src/lib/rules/weak-crypto-rules.ts`) ───────────────
  {
    id: "SEC_CRYPTO_WEAK_HASH",
    name: "Weak hash algorithm in security context",
    family: "weakCrypto",
    cwe: "CWE-328",
    defaultSeverity: "HIGH",
    languages: ["javascript", "typescript", "python"],
    disableKeys: [
      'disabledRules: ["SEC_CRYPTO_WEAK_HASH"]',
      'disabledRules: ["weak-crypto"]',
      'disabledRules: ["weakCrypto"]',
      "rules.weakCrypto: false",
      "rules.weakCryptoRules: false",
      "rules.crypto: false",
    ],
    description:
      "Flags MD5 or SHA-1 used for password hashing, signatures, tokens, or security digests.",
  },
  {
    id: "SEC_CRYPTO_WEAK_CIPHER_OR_ECB",
    name: "Weak symmetric cipher or ECB mode",
    family: "weakCrypto",
    cwe: "CWE-327",
    defaultSeverity: "CRITICAL",
    languages: ["javascript", "typescript", "python"],
    disableKeys: [
      'disabledRules: ["SEC_CRYPTO_WEAK_CIPHER_OR_ECB"]',
      'disabledRules: ["weak-crypto"]',
      'disabledRules: ["weakCrypto"]',
      "rules.weakCrypto: false",
      "rules.crypto: false",
    ],
    description: "Flags DES, 3DES, RC4, deprecated `createCipher`, or ECB block cipher mode usage.",
  },
  {
    id: "SEC_CRYPTO_STATIC_IV",
    name: "Static or hardcoded initialization vector (IV)",
    family: "weakCrypto",
    cwe: "CWE-329",
    defaultSeverity: "HIGH",
    languages: ["javascript", "typescript", "python"],
    disableKeys: [
      'disabledRules: ["SEC_CRYPTO_STATIC_IV"]',
      'disabledRules: ["weak-crypto"]',
      'disabledRules: ["weakCrypto"]',
      "rules.weakCrypto: false",
    ],
    description:
      "Flags constant, literal, or zero-filled IV/nonce values passed into symmetric cipher calls.",
  },
  {
    id: "SEC_CRYPTO_INSECURE_RANDOM",
    name: "Insecure PRNG in security context",
    family: "weakCrypto",
    cwe: "CWE-338",
    defaultSeverity: "HIGH",
    languages: ["javascript", "typescript", "python"],
    disableKeys: [
      'disabledRules: ["SEC_CRYPTO_INSECURE_RANDOM"]',
      'disabledRules: ["weak-crypto"]',
      'disabledRules: ["weakCrypto"]',
      "rules.weakCrypto: false",
    ],
    description:
      "Flags `Math.random()` or Python `random.*` calls used to generate tokens, secrets, or keys.",
  },
  {
    id: "SEC_CRYPTO_WEAK_RSA_KEY",
    name: "Insufficient RSA modulus key size (< 2048 bits)",
    family: "weakCrypto",
    cwe: "CWE-326",
    defaultSeverity: "HIGH",
    languages: ["javascript", "typescript", "python"],
    disableKeys: [
      'disabledRules: ["SEC_CRYPTO_WEAK_RSA_KEY"]',
      'disabledRules: ["weak-crypto"]',
      'disabledRules: ["weakCrypto"]',
      "rules.weakCrypto: false",
    ],
    description: "Flags RSA keypair generation configured with fewer than 2048 modulus bits.",
  },

  // ── JWT Misuse (`src/lib/rules/jwt-rules.ts`) ──────────────────────────────
  {
    id: "SEC_JWT_MISSING_VERIFICATION",
    name: "JWT missing signature or expiration verification",
    family: "jwt",
    cwe: "CWE-347",
    defaultSeverity: "CRITICAL",
    languages: ["javascript", "typescript", "python", "jsonwebtoken", "pyjwt"],
    disableKeys: [
      'disabledRules: ["SEC_JWT_MISSING_VERIFICATION"]',
      'disabledRules: ["jwt"]',
      'disabledRules: ["jwt-rules"]',
      'disabledRules: ["jwtRules"]',
      "rules.jwt: false",
      "rules.jwtRules: false",
    ],
    description:
      "Flags `jwt.decode()` without verification or options setting `verify=False` / `ignoreExpiration: true`.",
  },
  {
    id: "SEC_JWT_NONE_ALGORITHM",
    name: "JWT configured with insecure 'none' algorithm",
    family: "jwt",
    cwe: "CWE-327",
    defaultSeverity: "CRITICAL",
    languages: ["javascript", "typescript", "python", "jsonwebtoken", "pyjwt"],
    disableKeys: [
      'disabledRules: ["SEC_JWT_NONE_ALGORITHM"]',
      'disabledRules: ["jwt"]',
      'disabledRules: ["jwtRules"]',
      "rules.jwt: false",
    ],
    description: 'Flags JWT signing or verification allowing `"none"` in accepted algorithms.',
  },
  {
    id: "SEC_JWT_WEAK_LITERAL_SECRET",
    name: "JWT signed or verified with literal/short secret",
    family: "jwt",
    cwe: "CWE-798",
    defaultSeverity: "CRITICAL",
    languages: ["javascript", "typescript", "python", "jsonwebtoken", "pyjwt"],
    disableKeys: [
      'disabledRules: ["SEC_JWT_WEAK_LITERAL_SECRET"]',
      'disabledRules: ["jwt"]',
      'disabledRules: ["jwtRules"]',
      "rules.jwt: false",
    ],
    description: "Flags hardcoded string literals or short keys passed into JWT sign/verify calls.",
  },
  {
    id: "SEC_JWT_EXCESSIVE_EXPIRY",
    name: "JWT configured with excessive or missing expiration",
    family: "jwt",
    cwe: "CWE-613",
    defaultSeverity: "HIGH",
    languages: ["javascript", "typescript", "python", "jsonwebtoken", "pyjwt"],
    disableKeys: [
      'disabledRules: ["SEC_JWT_EXCESSIVE_EXPIRY"]',
      'disabledRules: ["jwt"]',
      'disabledRules: ["jwtRules"]',
      "rules.jwt: false",
    ],
    description:
      "Flags JWT `expiresIn` / `exp` lifetimes exceeding `rules.jwt.maxExpirySeconds` (default 24h) or missing expiry.",
  },

  // ── Path Traversal & Zip Slip (`src/lib/rules/path-traversal-rules.ts`) ────
  {
    id: "SEC_PATH_TRAVERSAL",
    name: "Path traversal via unsanitized file path",
    family: "pathTraversal",
    cwe: "CWE-22",
    defaultSeverity: "HIGH",
    languages: ["javascript", "typescript", "python", "express", "flask", "django", "fastapi"],
    disableKeys: [
      'disabledRules: ["SEC_PATH_TRAVERSAL"]',
      'disabledRules: ["path-traversal"]',
      'disabledRules: ["pathTraversal"]',
      'disabledRules: ["pathTraversalRules"]',
      "rules.pathTraversal: false",
      "rules.pathTraversalRules: false",
    ],
    description:
      "Flags filesystem reads, writes, or `sendFile()` calls combining base paths with untrusted user input without containment verification.",
  },
  {
    id: "SEC_ZIP_SLIP",
    name: "Archive extraction without entry path validation (Zip Slip)",
    family: "pathTraversal",
    cwe: "CWE-22",
    defaultSeverity: "CRITICAL",
    languages: ["javascript", "typescript", "python"],
    disableKeys: [
      'disabledRules: ["SEC_ZIP_SLIP"]',
      'disabledRules: ["zip-slip"]',
      'disabledRules: ["zipSlip"]',
      'disabledRules: ["pathTraversal"]',
      "rules.pathTraversal: false",
      "rules.zipSlip: false",
    ],
    description:
      "Flags `tarfile.extractall()`, `zipfile.extract()`, or `unzipper` extraction calls lacking destination boundary checks.",
  },

  // ── Error Stack & Debug Exposure (`src/lib/rules/error-stack-debug-rules.ts`)
  {
    id: "SEC_ERROR_STACK_EXPOSURE",
    name: "Stack trace leaked in HTTP response",
    family: "errorStackDebug",
    cwe: "CWE-209",
    defaultSeverity: "HIGH",
    languages: ["javascript", "typescript", "python", "express", "flask", "django", "fastapi"],
    disableKeys: [
      'disabledRules: ["SEC_ERROR_STACK_EXPOSURE"]',
      'disabledRules: ["error-stack"]',
      'disabledRules: ["errorStack"]',
      'disabledRules: ["errorStackDebug"]',
      "rules.errorStackDebug: false",
      "rules.errorStack: false",
    ],
    description:
      "Flags HTTP responses returning `err.stack`, `traceback.format_exc()`, or raw stack trace payloads.",
  },
  {
    id: "SEC_ERROR_EXCEPTION_EXPOSURE",
    name: "Raw exception object returned in HTTP response",
    family: "errorStackDebug",
    cwe: "CWE-209",
    defaultSeverity: "MEDIUM",
    languages: ["javascript", "typescript", "python", "express", "flask", "django", "fastapi"],
    disableKeys: [
      'disabledRules: ["SEC_ERROR_EXCEPTION_EXPOSURE"]',
      'disabledRules: ["error-exposure"]',
      'disabledRules: ["errorExposure"]',
      'disabledRules: ["errorStackDebug"]',
      "rules.errorStackDebug: false",
      "rules.errorExposure: false",
    ],
    description:
      "Flags HTTP endpoints returning raw serialized `err` objects or unhandled exception strings to clients.",
  },
  {
    id: "SEC_ERROR_DB_EXPOSURE",
    name: "Raw database error details leaked in response",
    family: "errorStackDebug",
    cwe: "CWE-209",
    defaultSeverity: "HIGH",
    languages: ["javascript", "typescript", "python", "express", "flask", "django", "fastapi"],
    disableKeys: [
      'disabledRules: ["SEC_ERROR_DB_EXPOSURE"]',
      'disabledRules: ["errorStackDebug"]',
      "rules.errorStackDebug: false",
    ],
    description:
      "Flags HTTP responses returning database driver fields like `sqlMessage`, `driverError`, or `pgError`.",
  },
  {
    id: "SEC_DEBUG_MODE_ENABLED",
    name: "Debug mode enabled in server configuration",
    family: "errorStackDebug",
    cwe: "CWE-489",
    defaultSeverity: "HIGH",
    languages: ["javascript", "typescript", "python", "express", "flask", "django", "fastapi"],
    disableKeys: [
      'disabledRules: ["SEC_DEBUG_MODE_ENABLED"]',
      'disabledRules: ["errorStackDebug"]',
      "rules.errorStackDebug: false",
    ],
    description:
      "Flags production server configuration enabling debug mode (`app.run(debug=True)`, `app.set('env', 'development')`).",
  },

  // ── Default Credentials (`src/lib/rules/default-credential-rules.ts`) ──────
  {
    id: "SEC_DEFAULT_CREDENTIAL_PAIR",
    name: "Default or vendor username/password pair",
    family: "defaultCredentials",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["docker-compose", "yaml", "json", "env", "javascript", "typescript", "python"],
    disableKeys: [
      'disabledRules: ["SEC_DEFAULT_CREDENTIAL_PAIR"]',
      'disabledRules: ["default-credentials"]',
      'disabledRules: ["defaultCredentials"]',
      'disabledRules: ["defaultCredentialRules"]',
      "rules.defaultCredentials: false",
      "rules.defaultCredentialRules: false",
    ],
    description:
      "Flags well-known default credential pairs (e.g. `admin/admin`, `root/toor`, `postgres/postgres`).",
  },
  {
    id: "SEC_WEAK_DEFAULT_PASSWORD",
    name: "Weak literal password in configuration or seed data",
    family: "defaultCredentials",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["docker-compose", "yaml", "json", "env", "javascript", "typescript", "python"],
    disableKeys: [
      'disabledRules: ["SEC_WEAK_DEFAULT_PASSWORD"]',
      'disabledRules: ["default-credentials"]',
      'disabledRules: ["defaultCredentials"]',
      "rules.defaultCredentials: false",
    ],
    description:
      "Flags trivial literal passwords (`password123`, `admin123`, `123456`) outside example or test files.",
  },

  // ── ReDoS (`src/lib/rules/redos-rules.ts`) ─────────────────────────────────
  {
    id: "SEC_REDOS",
    name: "Regular Expression Denial of Service (ReDoS)",
    family: "redos",
    cwe: "CWE-1333",
    defaultSeverity: "HIGH",
    languages: ["javascript", "typescript", "python"],
    disableKeys: [
      'disabledRules: ["SEC_REDOS"]',
      'disabledRules: ["redos"]',
      'disabledRules: ["redosRules"]',
      "rules.redos: false",
      "rules.redosRules: false",
    ],
    description:
      "Flags catastrophic backtracking hazards (nested quantifiers, overlapping alternations) in JS/TS and Python regexes.",
  },

  // ── Unicode / Trojan Source (`src/lib/rules/unicode-rules.ts`) ─────────────
  {
    id: "SEC_UNICODE_BIDI_CONTROL",
    name: "Hidden bidirectional Unicode control character (Trojan Source)",
    family: "unicode",
    cwe: "CWE-1007",
    defaultSeverity: "HIGH",
    languages: ["all"],
    disableKeys: [
      'disabledRules: ["SEC_UNICODE_BIDI_CONTROL"]',
      "rules.unicode: false",
      "rules.unicodeRules: false",
    ],
    description:
      "Flags bidirectional override/isolate codepoints (CVE-2021-42574) in source files outside localized assets.",
  },
  {
    id: "SEC_UNICODE_ZERO_WIDTH",
    name: "Zero-width or invisible Unicode character",
    family: "unicode",
    cwe: "CWE-1007",
    defaultSeverity: "HIGH",
    languages: ["all"],
    disableKeys: [
      'disabledRules: ["SEC_UNICODE_ZERO_WIDTH"]',
      "rules.unicode: false",
      "rules.unicodeRules: false",
    ],
    description:
      "Flags invisible zero-width joiners/spaces or embedded BOM characters (CVE-2021-42694) inside code.",
  },
  {
    id: "SEC_UNICODE_HOMOGLYPH_IDENTIFIER",
    name: "Mixed-script homoglyph identifier",
    family: "unicode",
    cwe: "CWE-1007",
    defaultSeverity: "HIGH",
    languages: ["all"],
    disableKeys: [
      'disabledRules: ["SEC_UNICODE_HOMOGLYPH_IDENTIFIER"]',
      "rules.unicode: false",
      "rules.unicodeRules: false",
    ],
    description:
      "Flags look-alike Cyrillic or Greek confusable characters mixed into Latin code identifiers.",
  },

  // ── Obfuscation (`src/lib/rules/obfuscation-rules.ts`) ─────────────────────
  {
    id: "SEC_OBFUSC_DECODE_EXECUTE",
    name: "Decode-and-execute obfuscated payload",
    family: "obfuscation",
    cwe: "CWE-506",
    defaultSeverity: "HIGH",
    languages: ["javascript", "typescript", "python", "shell"],
    disableKeys: ['disabledRules: ["SEC_OBFUSC_DECODE_EXECUTE"]'],
    description:
      "Flags dynamic decode-and-execute chains such as `eval(atob(...))` or `exec(base64.b64decode(...))`.",
  },
  {
    id: "SEC_OBFUSC_LONG_BASE64_BLOB",
    name: "Suspiciously long encoded base64 blob",
    family: "obfuscation",
    cwe: "CWE-506",
    defaultSeverity: "MEDIUM",
    languages: ["all"],
    disableKeys: ['disabledRules: ["SEC_OBFUSC_LONG_BASE64_BLOB"]'],
    description:
      "Flags long contiguous base64 payloads (>= 200 chars) introduced outside lockfiles and image data URIs.",
  },
  {
    id: "SEC_OBFUSC_LONG_HEX_BLOB",
    name: "Suspiciously long hex-encoded blob",
    family: "obfuscation",
    cwe: "CWE-506",
    defaultSeverity: "MEDIUM",
    languages: ["all"],
    disableKeys: ['disabledRules: ["SEC_OBFUSC_LONG_HEX_BLOB"]'],
    description: "Flags long contiguous hex strings (>= 200 chars) outside lockfiles and fixtures.",
  },

  // ── Outbound Destinations (`src/lib/rules/outbound-rules.ts`) ──────────────
  {
    id: "SEC_OUTBOUND_RAW_IP",
    name: "Outbound call or URL targeting a public IP literal",
    family: "outbound",
    cwe: NO_CWE_VALUE,
    defaultSeverity: "MEDIUM",
    languages: ["all"],
    disableKeys: ['disabledRules: ["SEC_OUTBOUND_RAW_IP"]'],
    description:
      "Flags newly added non-RFC1918 public IPv4/IPv6 URLs introduced in source code or configs.",
  },
  {
    id: "SEC_OUTBOUND_URL_SHORTENER",
    name: "URL shortener domain in code or scripts",
    family: "outbound",
    cwe: NO_CWE_VALUE,
    defaultSeverity: "MEDIUM",
    languages: ["all"],
    disableKeys: ['disabledRules: ["SEC_OUTBOUND_URL_SHORTENER"]'],
    description:
      "Flags well-known URL shortener links (e.g. `bit.ly`, `t.co`, `tinyurl.com`) obfuscating destinations.",
  },
  {
    id: "SEC_OUTBOUND_PASTE_SITE",
    name: "Paste or temporary file-hosting domain reference",
    family: "outbound",
    cwe: NO_CWE_VALUE,
    defaultSeverity: "MEDIUM",
    languages: ["all"],
    disableKeys: ['disabledRules: ["SEC_OUTBOUND_PASTE_SITE"]'],
    description:
      "Flags references to paste or anonymous upload hosts (`pastebin.com`, `hastebin.com`, `file.io`).",
  },

  // ── Sensitive Files (`src/lib/rules/sensitive-file-rules.ts`) ──────────────
  {
    id: "SEC_SENSITIVE_FILE_NAME",
    name: "Sensitive key, certificate, env, or database dump file committed",
    family: "sensitiveFiles",
    cwe: NO_CWE_VALUE,
    defaultSeverity: "HIGH",
    languages: ["repository"],
    disableKeys: ['disabledRules: ["SEC_SENSITIVE_FILE_NAME"]'],
    description:
      "Flags committed private keys (`.pem`, `.key`, `.p12`), env files (`.env`), or database dumps (`.sql`, `.sqlite`).",
  },

  // ── Dependency & License Rules ─────────────────────────────────────────────
  {
    id: "DEPENDENCY_TYPOSQUAT",
    name: "Potential typosquatted dependency",
    family: "dependencies",
    cwe: NO_CWE_VALUE,
    defaultSeverity: "HIGH",
    languages: ["npm", "pypi"],
    disableKeys: ['disabledRules: ["DEPENDENCY_TYPOSQUAT"]'],
    description:
      "Flags newly added npm/PyPI dependencies within small edit distance of popular packages.",
  },
  {
    id: "DEPENDENCY_GIT_OR_TARBALL",
    name: "Git URL or raw tarball dependency source",
    family: "dependencies",
    cwe: NO_CWE_VALUE,
    defaultSeverity: "HIGH",
    languages: ["npm", "pypi"],
    disableKeys: ['disabledRules: ["DEPENDENCY_GIT_OR_TARBALL"]'],
    description:
      "Flags package dependencies fetched directly from git repositories or arbitrary tarball URLs.",
  },
  {
    id: "DEPENDENCY_LIFECYCLE_SCRIPT",
    name: "Automatic install lifecycle script",
    family: "dependencies",
    cwe: NO_CWE_VALUE,
    defaultSeverity: "HIGH",
    languages: ["npm"],
    disableKeys: ['disabledRules: ["DEPENDENCY_LIFECYCLE_SCRIPT"]'],
    description:
      "Flags newly introduced `preinstall`, `install`, or `postinstall` shell hooks in `package.json`.",
  },
  {
    id: "SEC_LICENSE_DENIED",
    name: "Disallowed dependency license",
    family: "licenses",
    cwe: NO_CWE_VALUE,
    defaultSeverity: "HIGH",
    languages: ["npm", "pypi"],
    disableKeys: ['disabledRules: ["SEC_LICENSE_DENIED"]', "rules.licenses.enabled: false"],
    description:
      "Flags newly added dependencies whose SPDX license appears in `.secureflow.json` `denyList` or violates `allowList`.",
  },
  {
    id: "SEC_LICENSE_UNKNOWN",
    name: "Unknown dependency license",
    family: "licenses",
    cwe: NO_CWE_VALUE,
    defaultSeverity: "LOW",
    languages: ["npm", "pypi"],
    disableKeys: [
      'disabledRules: ["SEC_LICENSE_UNKNOWN"]',
      "rules.licenses.reportUnknown: false",
      "rules.licenses.enabled: false",
    ],
    description:
      "Reports newly added dependencies whose SPDX license cannot be resolved deterministically offline.",
  },

  // ── IaC Rules (`src/lib/rules/iac-rules.ts`) ───────────────────────────────
  {
    id: "IAC_DOCKERFILE_USER_ROOT",
    name: "Dockerfile running as root user",
    family: "iac",
    cwe: "CWE-250",
    defaultSeverity: "HIGH",
    languages: ["dockerfile"],
    disableKeys: ['disabledRules: ["IAC_DOCKERFILE_USER_ROOT"]', "rules.iac: false", "iac: false"],
    description:
      "Flags `USER root` / `USER 0` or missing non-root `USER` instruction in Dockerfiles.",
  },
  {
    id: "IAC_K8S_PRIVILEGED_CONTAINER",
    name: "Kubernetes privileged container enabled",
    family: "iac",
    cwe: "CWE-250",
    defaultSeverity: "HIGH",
    languages: ["kubernetes", "yaml", "helm"],
    disableKeys: [
      'disabledRules: ["IAC_K8S_PRIVILEGED_CONTAINER"]',
      "rules.iac: false",
      "iac: false",
    ],
    description:
      "Flags `privileged: true` inside Kubernetes container securityContext definitions.",
  },
  {
    id: "IAC_K8S_HOSTPATH_VOLUME",
    name: "Kubernetes hostPath volume mount",
    family: "iac",
    cwe: NO_CWE_VALUE,
    defaultSeverity: "HIGH",
    languages: ["kubernetes", "yaml", "helm"],
    disableKeys: ['disabledRules: ["IAC_K8S_HOSTPATH_VOLUME"]', "rules.iac: false", "iac: false"],
    description: "Flags Kubernetes pod `hostPath` volumes exposing host filesystem directories.",
  },
  {
    id: "IAC_LATEST_IMAGE_TAG",
    name: "Latest or unpinned container image tag",
    family: "iac",
    cwe: NO_CWE_VALUE,
    defaultSeverity: "MEDIUM",
    languages: ["dockerfile", "kubernetes", "docker-compose"],
    disableKeys: ['disabledRules: ["IAC_LATEST_IMAGE_TAG"]', "rules.iac: false", "iac: false"],
    description:
      "Flags container images using `:latest` or mutable tags instead of versioned tags or SHA256 digests.",
  },
  {
    id: "IAC_TF_OPEN_INGRESS",
    name: "Terraform open ingress security group rule (0.0.0.0/0)",
    family: "iac",
    cwe: NO_CWE_VALUE,
    defaultSeverity: "HIGH",
    languages: ["terraform", "hcl"],
    disableKeys: ['disabledRules: ["IAC_TF_OPEN_INGRESS"]', "rules.iac: false", "iac: false"],
    description:
      "Flags Terraform ingress rules permitting unrestricted `0.0.0.0/0` or `::/0` network access.",
  },
  {
    id: "IAC_TF_PUBLIC_S3_ACL",
    name: "Terraform public S3 bucket ACL",
    family: "iac",
    cwe: NO_CWE_VALUE,
    defaultSeverity: "HIGH",
    languages: ["terraform", "hcl"],
    disableKeys: ['disabledRules: ["IAC_TF_PUBLIC_S3_ACL"]', "rules.iac: false", "iac: false"],
    description:
      "Flags S3 bucket configurations using `public-read`, `public-read-write`, or website ACLs.",
  },
  {
    id: "IAC_TF_UNENCRYPTED_STORAGE",
    name: "Terraform unencrypted storage flag",
    family: "iac",
    cwe: "CWE-311",
    defaultSeverity: "HIGH",
    languages: ["terraform", "hcl"],
    disableKeys: [
      'disabledRules: ["IAC_TF_UNENCRYPTED_STORAGE"]',
      "rules.iac: false",
      "iac: false",
    ],
    description:
      "Flags Terraform storage resources explicitly setting `encrypted = false` or `storage_encrypted = false`.",
  },
  {
    id: "IAC_DOCKER_SOCKET_MOUNT",
    name: "Docker socket mount exposure",
    family: "iac",
    cwe: NO_CWE_VALUE,
    defaultSeverity: "CRITICAL",
    languages: ["dockerfile", "docker-compose", "kubernetes"],
    disableKeys: ['disabledRules: ["IAC_DOCKER_SOCKET_MOUNT"]', "rules.iac: false", "iac: false"],
    description: "Flags mounting `/var/run/docker.sock` inside containers or pods.",
  },
  {
    id: "IAC_CONTAINER_HOST_NAMESPACE",
    name: "Container host namespace sharing",
    family: "iac",
    cwe: NO_CWE_VALUE,
    defaultSeverity: "HIGH",
    languages: ["kubernetes", "docker-compose"],
    disableKeys: [
      'disabledRules: ["IAC_CONTAINER_HOST_NAMESPACE"]',
      "rules.iac: false",
      "iac: false",
    ],
    description:
      "Flags `hostNetwork: true`, `hostPID: true`, `hostIPC: true`, or `network_mode: host`.",
  },
  {
    id: "IAC_K8S_PRIVILEGE_ESCALATION_OR_CAP",
    name: "Kubernetes privilege escalation or dangerous Linux capability",
    family: "iac",
    cwe: "CWE-250",
    defaultSeverity: "HIGH",
    languages: ["kubernetes", "yaml", "helm"],
    disableKeys: [
      'disabledRules: ["IAC_K8S_PRIVILEGE_ESCALATION_OR_CAP"]',
      "rules.iac: false",
      "iac: false",
    ],
    description:
      "Flags `allowPrivilegeEscalation: true` or added dangerous capabilities (`SYS_ADMIN`, `NET_ADMIN`, `ALL`).",
  },
  {
    id: "IAC_TF_IAM_WILDCARD_POLICY",
    name: "Terraform IAM wildcard action policy",
    family: "iac",
    cwe: "CWE-732",
    defaultSeverity: "HIGH",
    languages: ["terraform", "hcl", "iam"],
    disableKeys: [
      'disabledRules: ["IAC_TF_IAM_WILDCARD_POLICY"]',
      "rules.iac: false",
      "iac: false",
    ],
    description: "Flags IAM policy statements granting wildcard `Action: '*'` privileges.",
  },
  {
    id: "IAC_IAM_WILDCARD_FULL_ADMIN",
    name: "IAM policy grants wildcard Action on wildcard Resource",
    family: "iac",
    cwe: "CWE-732",
    defaultSeverity: "CRITICAL",
    languages: ["terraform", "hcl", "iam"],
    disableKeys: [
      'disabledRules: ["IAC_IAM_WILDCARD_FULL_ADMIN"]',
      "rules.iac: false",
      "iac: false",
    ],
    description:
      "Flags IAM policy statements allowing both `Action: '*'` and `Resource: '*'` (full admin).",
  },
  {
    id: "IAC_IAM_WILDCARD_PRINCIPAL_NO_CONDITIONS",
    name: "IAM policy grants wildcard Principal without conditions",
    family: "iac",
    cwe: "CWE-732",
    defaultSeverity: "HIGH",
    languages: ["terraform", "hcl", "iam"],
    disableKeys: [
      'disabledRules: ["IAC_IAM_WILDCARD_PRINCIPAL_NO_CONDITIONS"]',
      "rules.iac: false",
      "iac: false",
    ],
    description:
      "Flags IAM trust or resource policies setting `Principal: '*'` with no Condition block.",
  },
  {
    id: "IAC_IAM_PASSROLE_WILDCARD",
    name: "IAM policy grants iam:PassRole on wildcard Resource",
    family: "iac",
    cwe: "CWE-269",
    defaultSeverity: "HIGH",
    languages: ["terraform", "hcl", "iam"],
    disableKeys: ['disabledRules: ["IAC_IAM_PASSROLE_WILDCARD"]', "rules.iac: false", "iac: false"],
    description:
      "Flags `iam:PassRole` allowed on `Resource: '*'`, permitting role privilege escalation.",
  },
  {
    id: "IAC_K8S_CLUSTER_ADMIN_OR_WILDCARD_RBAC",
    name: "Kubernetes ClusterRoleBinding to cluster-admin or wildcard RBAC",
    family: "iac",
    cwe: "CWE-269",
    defaultSeverity: "CRITICAL",
    languages: ["kubernetes", "yaml", "helm"],
    disableKeys: [
      'disabledRules: ["IAC_K8S_CLUSTER_ADMIN_OR_WILDCARD_RBAC"]',
      "rules.iac: false",
      "iac: false",
    ],
    description:
      "Flags Kubernetes RBAC rules binding to `cluster-admin` or granting `'*'` verbs on `'*'` resources.",
  },
  {
    id: "IAC_DOCKERFILE_SECRET_ENV_ARG",
    name: "Dockerfile secret in ENV or ARG directive",
    family: "iac",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["dockerfile"],
    disableKeys: [
      'disabledRules: ["IAC_DOCKERFILE_SECRET_ENV_ARG"]',
      "rules.iac: false",
      "iac: false",
    ],
    description:
      "Flags hardcoded secrets or passwords assigned inside Dockerfile `ENV` or `ARG` instructions.",
  },
  {
    id: "IAC_DOCKERFILE_CURL_PIPE_SHELL",
    name: "Dockerfile piping remote download into shell interpreter",
    family: "iac",
    cwe: "CWE-829",
    defaultSeverity: "HIGH",
    languages: ["dockerfile"],
    disableKeys: [
      'disabledRules: ["IAC_DOCKERFILE_CURL_PIPE_SHELL"]',
      "rules.iac: false",
      "iac: false",
    ],
    description:
      "Flags Dockerfile `RUN` instructions executing `curl ... | sh` or `wget ... | bash`.",
  },
  {
    id: "IAC_COMPOSE_PRIVILEGED_CONTAINER",
    name: "Docker Compose privileged container enabled",
    family: "iac",
    cwe: "CWE-250",
    defaultSeverity: "HIGH",
    languages: ["docker-compose", "yaml"],
    disableKeys: [
      'disabledRules: ["IAC_COMPOSE_PRIVILEGED_CONTAINER"]',
      "rules.iac: false",
      "iac: false",
    ],
    description: "Flags `privileged: true` services in `docker-compose.yml`.",
  },

  // ── GitHub Actions Workflow Rules (`src/lib/rules/workflow-rules.ts`) ──────
  {
    id: "WORKFLOW_PULL_REQUEST_TARGET_CHECKOUT",
    name: "PR target trigger with PR head checkout",
    family: "workflow",
    cwe: "CWE-94",
    defaultSeverity: "CRITICAL",
    languages: ["github-actions", "yaml"],
    disableKeys: ['disabledRules: ["WORKFLOW_PULL_REQUEST_TARGET_CHECKOUT"]'],
    description:
      "Flags `pull_request_target` workflows checking out untrusted pull request head code.",
  },
  {
    id: "WORKFLOW_SCRIPT_INJECTION",
    name: "Script injection via github.event context",
    family: "workflow",
    cwe: "CWE-94",
    defaultSeverity: "HIGH",
    languages: ["github-actions", "yaml"],
    disableKeys: ['disabledRules: ["WORKFLOW_SCRIPT_INJECTION"]'],
    description:
      "Flags `${{ github.event.* }}` interpolated directly into `run:` shell commands without `env:`.",
  },
  {
    id: "WORKFLOW_UNPINNED_ACTION",
    name: "Action not pinned to full commit SHA",
    family: "workflow",
    cwe: "CWE-829",
    defaultSeverity: "MEDIUM",
    languages: ["github-actions", "yaml"],
    disableKeys: ['disabledRules: ["WORKFLOW_UNPINNED_ACTION"]'],
    description:
      "Flags third-party GitHub Actions pinned to mutable tags/branches instead of 40-char commit SHAs.",
  },
  {
    id: "WORKFLOW_PERMISSIONS_BROAD_OR_MISSING",
    name: "Excessive or missing workflow permissions",
    family: "workflow",
    cwe: "CWE-250",
    defaultSeverity: "HIGH",
    languages: ["github-actions", "yaml"],
    disableKeys: ['disabledRules: ["WORKFLOW_PERMISSIONS_BROAD_OR_MISSING"]'],
    description:
      "Flags GitHub Actions workflows declaring `permissions: write-all` or omitting explicit `permissions:`.",
  },
  {
    id: "WORKFLOW_SECRETS_INHERIT_THIRD_PARTY",
    name: "Secrets inherit on third-party reusable workflow",
    family: "workflow",
    cwe: "CWE-200",
    defaultSeverity: "HIGH",
    languages: ["github-actions", "yaml"],
    disableKeys: ['disabledRules: ["WORKFLOW_SECRETS_INHERIT_THIRD_PARTY"]'],
    description: "Flags `secrets: inherit` passed to external reusable GitHub Actions workflows.",
  },

  // ── CLI Workflow Rules (`packages/cli/src/workflow-rules.ts`) ──────────────
  {
    id: "WORKFLOW-UNPINNED-ACTION",
    name: "CLI: Action not pinned to full commit SHA",
    family: "cliWorkflow",
    cwe: "CWE-829",
    defaultSeverity: "MEDIUM",
    languages: ["github-actions", "yaml"],
    disableKeys: ["inline: // secureflow-ignore WORKFLOW-UNPINNED-ACTION"],
    description: "CLI deterministic check for third-party actions not pinned to a 40-char SHA.",
  },
  {
    id: "WORKFLOW-PR-TARGET-CHECKOUT",
    name: "CLI: PR target trigger with PR head checkout",
    family: "cliWorkflow",
    cwe: "CWE-94",
    defaultSeverity: "CRITICAL",
    languages: ["github-actions", "yaml"],
    disableKeys: ["inline: # secureflow-ignore WORKFLOW-PR-TARGET-CHECKOUT"],
    description: "CLI check for `pull_request_target` combined with PR head ref checkout.",
  },
  {
    id: "WORKFLOW-PERMISSIONS-BROAD-OR-MISSING",
    name: "CLI: Missing or overly broad workflow permissions",
    family: "cliWorkflow",
    cwe: "CWE-250",
    defaultSeverity: "HIGH",
    languages: ["github-actions", "yaml"],
    disableKeys: ["inline: # secureflow-ignore WORKFLOW-PERMISSIONS-BROAD-OR-MISSING"],
    description: "CLI check for missing or `write-all` GitHub Actions permissions.",
  },
  {
    id: "WORKFLOW-SCRIPT-INJECTION",
    name: "CLI: Untrusted event field in run step",
    family: "cliWorkflow",
    cwe: "CWE-94",
    defaultSeverity: "HIGH",
    languages: ["github-actions", "yaml"],
    disableKeys: ["inline: # secureflow-ignore WORKFLOW-SCRIPT-INJECTION"],
    description: "CLI check for inline `${{ github.event.* }}` interpolation in `run:` scripts.",
  },

  // ── QNX DDK Rules (`packages/cli/src/qnx-ddk-rules.ts`) ────────────────────
  {
    id: "QNX-RT-001",
    name: "Dynamic memory allocation on a real-time path",
    family: "qnxDdk",
    cwe: NO_CWE_VALUE,
    defaultSeverity: "MEDIUM",
    languages: ["qnx", "c", "cpp"],
    disableKeys: ["inline: // secureflow-ignore[rule=QNX-RT-001]"],
    description:
      "Flags dynamic heap allocation (`malloc`/`calloc`/`new`) inside annotated QNX real-time paths.",
  },
  {
    id: "QNX-RT-002",
    name: "Blocking call on a real-time path",
    family: "qnxDdk",
    cwe: NO_CWE_VALUE,
    defaultSeverity: "MEDIUM",
    languages: ["qnx", "c", "cpp"],
    disableKeys: ["inline: // secureflow-ignore[rule=QNX-RT-002]"],
    description: "Flags blocking I/O or unbounded sleeps inside QNX real-time sections.",
  },
  {
    id: "QNX-API-001",
    name: "InterruptAttach() was removed in QNX 8.0",
    family: "qnxDdk",
    cwe: "CWE-477",
    defaultSeverity: "MEDIUM",
    languages: ["qnx", "c", "cpp"],
    disableKeys: ["inline: // secureflow-ignore[rule=QNX-API-001]"],
    description: "Flags deprecated `InterruptAttach()` calls removed in QNX SDP 8.0.",
  },
  {
    id: "QNX-MSG-001",
    name: "MsgReceive() result is not checked",
    family: "qnxDdk",
    cwe: "CWE-252",
    defaultSeverity: "MEDIUM",
    languages: ["qnx", "c", "cpp"],
    disableKeys: ["inline: // secureflow-ignore[rule=QNX-MSG-001]"],
    description:
      "Flags QNX `MsgReceive()` / `MsgReceivev()` calls whose return status is unchecked.",
  },
  {
    id: "QNX-MSG-002",
    name: "ctp->info.msglen used in a resource manager",
    family: "qnxDdk",
    cwe: "CWE-20",
    defaultSeverity: "MEDIUM",
    languages: ["qnx", "c", "cpp"],
    disableKeys: ["inline: // secureflow-ignore[rule=QNX-MSG-002]"],
    description:
      "Flags trusting `ctp->info.msglen` instead of `ctp->size` for combine-message safety.",
  },
  {
    id: "QNX-IOCTL-001",
    name: "devctl payload read without checking received length",
    family: "qnxDdk",
    cwe: "CWE-20",
    defaultSeverity: "HIGH",
    languages: ["qnx", "c", "cpp"],
    disableKeys: ["inline: // secureflow-ignore[rule=QNX-IOCTL-001]"],
    description:
      "Flags `_IO_INPUT_PAYLOAD` / `_DEVCTL_DATA` reads without verifying `ctp->size` or `resmgr_msgget()`.",
  },
  {
    id: "QNX-IOCTL-002",
    name: "msg->i.nbytes used in a devctl handler",
    family: "qnxDdk",
    cwe: "CWE-20",
    defaultSeverity: "MEDIUM",
    languages: ["qnx", "c", "cpp"],
    disableKeys: ["inline: // secureflow-ignore[rule=QNX-IOCTL-002]"],
    description: "Flags trusting client-supplied `msg->i.nbytes` instead of `ctp->size`.",
  },
  {
    id: "QNX-MEM-001",
    name: "Device mapping result is not checked",
    family: "qnxDdk",
    cwe: "CWE-252",
    defaultSeverity: "MEDIUM",
    languages: ["qnx", "c", "cpp"],
    disableKeys: ["inline: // secureflow-ignore[rule=QNX-MEM-001]"],
    description:
      "Flags `mmap_device_memory()` or `mmap_device_io()` results not checked against failure sentinels.",
  },
  {
    id: "QNX-RES-001",
    name: "Resource acquired but never released in file",
    family: "qnxDdk",
    cwe: "CWE-772",
    defaultSeverity: "LOW",
    languages: ["qnx", "c", "cpp"],
    disableKeys: ["inline: // secureflow-ignore[rule=QNX-RES-001]"],
    description:
      "Flags `resmgr_attach`, `ChannelCreate`, `mmap_device_*` without a matching release call.",
  },
  {
    id: "QNX-BOUNDS-001",
    name: "Client-supplied length used as copy size without bounds check",
    family: "qnxDdk",
    cwe: "CWE-130",
    defaultSeverity: "HIGH",
    languages: ["qnx", "c", "cpp"],
    disableKeys: ["inline: // secureflow-ignore[rule=QNX-BOUNDS-001]"],
    description:
      "Flags `memcpy`/`resmgr_msgread` copy lengths derived from client headers without destination bounds checks.",
  },
  {
    id: "QNX-BOUNDS-002",
    name: "Arithmetic on client-supplied value in allocation size",
    family: "qnxDdk",
    cwe: "CWE-190",
    defaultSeverity: "HIGH",
    languages: ["qnx", "c", "cpp"],
    disableKeys: ["inline: // secureflow-ignore[rule=QNX-BOUNDS-002]"],
    description:
      "Flags unchecked multiplication or addition on client-supplied sizes passed into allocation calls.",
  },
  {
    id: "QNX-BOUNDS-003",
    name: "Unbounded string function in driver code",
    family: "qnxDdk",
    cwe: "CWE-120",
    defaultSeverity: "MEDIUM",
    languages: ["qnx", "c", "cpp"],
    disableKeys: ["inline: // secureflow-ignore[rule=QNX-BOUNDS-003]"],
    description: "Flags `strcpy`/`sprintf` in QNX drivers instead of `strlcpy`/`snprintf`.",
  },

  // ── QNX Build Provenance Rules (`packages/cli/src/qnx-build-rules.ts`) ─────
  {
    id: "QNX-BUILD-001",
    name: "qcc target selected without compiler version",
    family: "qnxBuild",
    cwe: NO_CWE_VALUE,
    defaultSeverity: "LOW",
    languages: ["qnx", "makefile", "cmake", "shell"],
    disableKeys: ["inline: # secureflow-ignore[rule=QNX-BUILD-001]"],
    description: "Flags `qcc -V` invocations selecting a target without a pinned compiler version.",
  },
  {
    id: "QNX-BUILD-002",
    name: "Compiler invoked without target architecture",
    family: "qnxBuild",
    cwe: NO_CWE_VALUE,
    defaultSeverity: "MEDIUM",
    languages: ["qnx", "makefile", "cmake", "shell"],
    disableKeys: ["inline: # secureflow-ignore[rule=QNX-BUILD-002]"],
    description: "Flags `qcc`/`q++` commands lacking an explicit target architecture tuple.",
  },
  {
    id: "QNX-BUILD-003",
    name: "QNX Software Center install without package version",
    family: "qnxBuild",
    cwe: NO_CWE_VALUE,
    defaultSeverity: "MEDIUM",
    languages: ["qnx", "shell", "ci"],
    disableKeys: ["inline: # secureflow-ignore[rule=QNX-BUILD-003]"],
    description: "Flags `qnxsoftwarecenter_clt` package installs missing `/package_version`.",
  },
  {
    id: "QNX-BUILD-004",
    name: "Bootable buildfile does not name target architecture",
    family: "qnxBuild",
    cwe: NO_CWE_VALUE,
    defaultSeverity: "MEDIUM",
    languages: ["qnx", "buildfile"],
    disableKeys: ["inline: # secureflow-ignore[rule=QNX-BUILD-004]"],
    description: "Flags bootable `.build` files omitting `[virtual=<arch>,...]` in bootstrap.",
  },
  {
    id: "QNX-BUILD-005",
    name: "mkqnximage virtual target created without --arch",
    family: "qnxBuild",
    cwe: NO_CWE_VALUE,
    defaultSeverity: "LOW",
    languages: ["qnx", "shell", "makefile"],
    disableKeys: ["inline: # secureflow-ignore[rule=QNX-BUILD-005]"],
    description: "Flags `mkqnximage` invocations omitting explicit `--arch`.",
  },
  {
    id: "QNX-SECRET-001",
    name: "Password or license key written on command line",
    family: "qnxBuild",
    cwe: "CWE-214",
    defaultSeverity: "HIGH",
    languages: ["qnx", "shell", "ci"],
    disableKeys: ["inline: # secureflow-ignore[rule=QNX-SECRET-001]"],
    description: "Flags passwords or license keys passed inline to QNX CLI or `sshpass` commands.",
  },
  {
    id: "QNX-SECRET-002",
    name: "Private key embedded in build file",
    family: "qnxBuild",
    cwe: "CWE-798",
    defaultSeverity: "CRITICAL",
    languages: ["qnx", "buildfile", "shell"],
    disableKeys: ["inline: # secureflow-ignore[rule=QNX-SECRET-002]"],
    description: "Flags embedded PEM private key headers inside QNX buildfiles or scripts.",
  },
  {
    id: "QNX-SECRET-003",
    name: "Credential value hardcoded in build file",
    family: "qnxBuild",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["qnx", "buildfile", "makefile", "cmake", "shell"],
    disableKeys: ["inline: # secureflow-ignore[rule=QNX-SECRET-003]"],
    description: "Flags hardcoded password or token literals in QNX build files.",
  },
  {
    id: "QNX-SECRET-004",
    name: "Password hash embedded in image shadow file",
    family: "qnxBuild",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["qnx", "buildfile"],
    disableKeys: ["inline: # secureflow-ignore[rule=QNX-SECRET-004]"],
    description: "Flags precomputed `/etc/shadow` crypt hashes committed into QNX IFS buildfiles.",
  },
  // ── Extended Cloud Provider Credential Rules (`src/lib/rules/cloud-provider-rules.ts`) ──
  {
    id: "SEC_CLOUD_ALIBABA_ACCESS_KEY",
    name: "Alibaba Cloud AccessKey ID or Secret",
    family: "cloudProviders",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["env", "typescript", "javascript", "python", "terraform", "yaml"],
    disableKeys: [
      'disabledRules: ["SEC_CLOUD_ALIBABA_ACCESS_KEY"]',
      "rules.cloudProviders: false",
      "rules.cloudProviderRules: false",
    ],
    description:
      "Detects Alibaba Cloud AccessKey IDs (`LTAI...`) and contextual AccessKey secrets with documented example key allowlist support.",
  },
  {
    id: "SEC_CLOUD_TENCENT_SECRET",
    name: "Tencent Cloud SecretId or SecretKey",
    family: "cloudProviders",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["env", "typescript", "javascript", "python", "terraform"],
    disableKeys: [
      'disabledRules: ["SEC_CLOUD_TENCENT_SECRET"]',
      "rules.cloudProviders: false",
      "rules.cloudProviderRules: false",
    ],
    description: "Detects Tencent Cloud SecretId (`AKID...`) and contextual SecretKey credentials.",
  },
  {
    id: "SEC_CLOUD_HUAWEI_SECRET",
    name: "Huawei Cloud AK/SK credential",
    family: "cloudProviders",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["env", "python", "typescript", "javascript", "terraform"],
    disableKeys: [
      'disabledRules: ["SEC_CLOUD_HUAWEI_SECRET"]',
      "rules.cloudProviders: false",
      "rules.cloudProviderRules: false",
    ],
    description:
      "Detects Huawei Cloud Access Key (AK/SK) credentials via Huawei/OBS SDK and key-name context.",
  },
  {
    id: "SEC_CLOUD_ORACLE_SIGNING_KEY",
    name: "Oracle Cloud (OCI) API signing key",
    family: "cloudProviders",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["env", "config", "python", "terraform"],
    disableKeys: [
      'disabledRules: ["SEC_CLOUD_ORACLE_SIGNING_KEY"]',
      "rules.cloudProviders: false",
      "rules.cloudProviderRules: false",
    ],
    description:
      "Detects Oracle Cloud Infrastructure (OCI) inline API signing private keys and passphrases while ignoring public OCIDs and key file paths.",
  },
  {
    id: "SEC_CLOUD_IBM_CLOUD_KEY",
    name: "IBM Cloud API key",
    family: "cloudProviders",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["env", "typescript", "javascript", "python", "terraform"],
    disableKeys: [
      'disabledRules: ["SEC_CLOUD_IBM_CLOUD_KEY"]',
      "rules.cloudProviders: false",
      "rules.cloudProviderRules: false",
    ],
    description:
      "Detects IBM Cloud IAM API keys (`IBMCLOUD_API_KEY` and `IamAuthenticator` context).",
  },
  {
    id: "SEC_CLOUD_LINODE_TOKEN",
    name: "Linode personal access token",
    family: "cloudProviders",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["env", "shell", "typescript", "javascript", "python"],
    disableKeys: [
      'disabledRules: ["SEC_CLOUD_LINODE_TOKEN"]',
      "rules.cloudProviders: false",
      "rules.cloudProviderRules: false",
    ],
    description:
      "Detects Linode APIv4 personal access tokens with Linode key-name or API endpoint context.",
  },
  {
    id: "SEC_CLOUD_VULTR_TOKEN",
    name: "Vultr API token",
    family: "cloudProviders",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["env", "shell", "typescript", "javascript", "python"],
    disableKeys: [
      'disabledRules: ["SEC_CLOUD_VULTR_TOKEN"]',
      "rules.cloudProviders: false",
      "rules.cloudProviderRules: false",
    ],
    description: "Detects Vultr API keys with Vultr key-name or `api.vultr.com` endpoint context.",
  },
  {
    id: "SEC_CLOUD_SCALEWAY_TOKEN",
    name: "Scaleway secret key",
    family: "cloudProviders",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["env", "typescript", "javascript", "python", "terraform"],
    disableKeys: [
      'disabledRules: ["SEC_CLOUD_SCALEWAY_TOKEN"]',
      "rules.cloudProviders: false",
      "rules.cloudProviderRules: false",
    ],
    description:
      "Detects Scaleway secret keys (`SCW_SECRET_KEY` and `X-Auth-Token` in Scaleway context) while ignoring public access/organization UUIDs.",
  },
  // ── Business SaaS API Token Rules (`src/lib/rules/saas-token-rules.ts`) ─────
  {
    id: "SEC_SAAS_ATLASSIAN_TOKEN",
    name: "Atlassian API token",
    family: "saasTokens",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["env", "typescript", "javascript", "python", "yaml"],
    disableKeys: [
      'disabledRules: ["SEC_SAAS_ATLASSIAN_TOKEN"]',
      "rules.saasTokens: false",
      "rules.saasTokenRules: false",
    ],
    description:
      "Flags leaked Atlassian (`ATATT...`, `ATLASSIAN_API_TOKEN`, `JIRA_API_TOKEN`, `CONFLUENCE_API_TOKEN`) credentials with revocation guidance.",
  },
  {
    id: "SEC_SAAS_AIRTABLE_PAT",
    name: "Airtable personal access token",
    family: "saasTokens",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["env", "typescript", "javascript", "python"],
    disableKeys: [
      'disabledRules: ["SEC_SAAS_AIRTABLE_PAT"]',
      "rules.saasTokens: false",
      "rules.saasTokenRules: false",
    ],
    description:
      "Flags Airtable Personal Access Tokens (`pat...`) and key-context assignments with revocation link.",
  },
  {
    id: "SEC_SAAS_HUBSPOT_TOKEN",
    name: "HubSpot private app token",
    family: "saasTokens",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["env", "typescript", "javascript", "python"],
    disableKeys: [
      'disabledRules: ["SEC_SAAS_HUBSPOT_TOKEN"]',
      "rules.saasTokens: false",
      "rules.saasTokenRules: false",
    ],
    description:
      "Flags HubSpot private app tokens (`pat-na1-...`, `pat-eu1-...`) and key-context secrets with revocation link.",
  },
  {
    id: "SEC_SAAS_SALESFORCE_SECRET",
    name: "Salesforce session token or client secret",
    family: "saasTokens",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["env", "typescript", "javascript", "python"],
    disableKeys: [
      'disabledRules: ["SEC_SAAS_SALESFORCE_SECRET"]',
      "rules.saasTokens: false",
      "rules.saasTokenRules: false",
    ],
    description:
      "Flags Salesforce session IDs (`00D...!A...`), Connected App client secrets, and security tokens with revocation link.",
  },
  {
    id: "SEC_SAAS_AUTH0_SECRET",
    name: "Auth0 client secret",
    family: "saasTokens",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["env", "typescript", "javascript", "python"],
    disableKeys: [
      'disabledRules: ["SEC_SAAS_AUTH0_SECRET"]',
      "rules.saasTokens: false",
      "rules.saasTokenRules: false",
    ],
    description:
      "Flags Auth0 M2M / Application client secrets while ignoring public client IDs and domains.",
  },
  {
    id: "SEC_SAAS_OKTA_TOKEN",
    name: "Okta API token",
    family: "saasTokens",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["env", "typescript", "javascript", "python", "shell"],
    disableKeys: [
      'disabledRules: ["SEC_SAAS_OKTA_TOKEN"]',
      "rules.saasTokens: false",
      "rules.saasTokenRules: false",
    ],
    description:
      "Flags Okta SSWS API tokens (`SSWS ...`, `00...` in Okta context, `OKTA_API_TOKEN`) with revocation link.",
  },
  {
    id: "SEC_SAAS_ZENDESK_TOKEN",
    name: "Zendesk API or OAuth token",
    family: "saasTokens",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["env", "typescript", "javascript", "python", "shell"],
    disableKeys: [
      'disabledRules: ["SEC_SAAS_ZENDESK_TOKEN"]',
      "rules.saasTokens: false",
      "rules.saasTokenRules: false",
    ],
    description:
      "Flags Zendesk `<email>/token:<secret>` credentials and token environment assignments with revocation link.",
  },
  {
    id: "SEC_SAAS_SHOPIFY_TOKEN",
    name: "Shopify access token or shared secret",
    family: "saasTokens",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["env", "typescript", "javascript", "python"],
    disableKeys: [
      'disabledRules: ["SEC_SAAS_SHOPIFY_TOKEN"]',
      "rules.saasTokens: false",
      "rules.saasTokenRules: false",
    ],
    description:
      "Flags Shopify access tokens and shared secrets (`shpat_`, `shpca_`, `shppa_`, `shpss_`, `X-Shopify-Access-Token`).",
  },
  {
    id: "SEC_SAAS_NOTION_TOKEN",
    name: "Notion integration token",
    family: "saasTokens",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["env", "typescript", "javascript", "python"],
    disableKeys: [
      'disabledRules: ["SEC_SAAS_NOTION_TOKEN"]',
      "rules.saasTokens: false",
      "rules.saasTokenRules: false",
    ],
    description:
      "Flags Notion internal integration tokens (`ntn_...`, `secret_...`) and Notion token variables with revocation link.",
  },
  // ── Payment Gateway Credential Rules (`src/lib/rules/payment-gateway-rules.ts`) ──
  {
    id: "SEC_PAY_RAZORPAY_SECRET",
    name: "Razorpay live or sandbox key secret",
    family: "paymentGateways",
    cwe: "CWE-798",
    defaultSeverity: "CRITICAL",
    languages: ["env", "typescript", "javascript", "python", "yaml"],
    disableKeys: [
      'disabledRules: ["SEC_PAY_RAZORPAY_SECRET"]',
      "rules.paymentGateways: false",
      "rules.paymentGatewayRules: false",
    ],
    description:
      "Detects leaked Razorpay key secrets (CRITICAL for live, LOW for test/sandbox) while exempting public `rzp_*` Key IDs alone.",
  },
  {
    id: "SEC_PAY_PAYTM_SECRET",
    name: "Paytm live or staging merchant key",
    family: "paymentGateways",
    cwe: "CWE-798",
    defaultSeverity: "CRITICAL",
    languages: ["env", "typescript", "javascript", "python", "yaml"],
    disableKeys: [
      'disabledRules: ["SEC_PAY_PAYTM_SECRET"]',
      "rules.paymentGateways: false",
      "rules.paymentGatewayRules: false",
    ],
    description:
      "Detects leaked Paytm merchant secret keys (CRITICAL for live, LOW for staging/sandbox) while exempting public `PAYTM_MID`.",
  },
  {
    id: "SEC_PAY_PAYPAL_SECRET",
    name: "PayPal live or sandbox client secret",
    family: "paymentGateways",
    cwe: "CWE-798",
    defaultSeverity: "CRITICAL",
    languages: ["env", "typescript", "javascript", "python", "shell"],
    disableKeys: [
      'disabledRules: ["SEC_PAY_PAYPAL_SECRET"]',
      "rules.paymentGateways: false",
      "rules.paymentGatewayRules: false",
    ],
    description:
      "Detects PayPal client secrets and `access_token$` tokens (CRITICAL for production, LOW for sandbox) while exempting `PAYPAL_CLIENT_ID`.",
  },
  {
    id: "SEC_PAY_PLAID_SECRET",
    name: "Plaid API secret or access token",
    family: "paymentGateways",
    cwe: "CWE-798",
    defaultSeverity: "CRITICAL",
    languages: ["env", "typescript", "javascript", "python"],
    disableKeys: [
      'disabledRules: ["SEC_PAY_PLAID_SECRET"]',
      "rules.paymentGateways: false",
      "rules.paymentGatewayRules: false",
    ],
    description:
      "Detects Plaid `secret` and `access-production-`/`access-sandbox-` tokens (CRITICAL for live, LOW for sandbox) while exempting `PLAID_CLIENT_ID` and `link-*`.",
  },
  {
    id: "SEC_PAY_SQUARE_SECRET",
    name: "Square access token or OAuth secret",
    family: "paymentGateways",
    cwe: "CWE-798",
    defaultSeverity: "CRITICAL",
    languages: ["env", "typescript", "javascript", "python"],
    disableKeys: [
      'disabledRules: ["SEC_PAY_SQUARE_SECRET"]',
      "rules.paymentGateways: false",
      "rules.paymentGatewayRules: false",
    ],
    description:
      "Detects Square `sq0csp-`/`EAAA...` live credentials (CRITICAL) and `sandbox-sq0csb-`/sandbox tokens (LOW) while exempting public `sq0idp-` Application IDs.",
  },
  {
    id: "SEC_PAY_ADYEN_SECRET",
    name: "Adyen live or test API / HMAC key",
    family: "paymentGateways",
    cwe: "CWE-798",
    defaultSeverity: "CRITICAL",
    languages: ["env", "typescript", "javascript", "python"],
    disableKeys: [
      'disabledRules: ["SEC_PAY_ADYEN_SECRET"]',
      "rules.paymentGateways: false",
      "rules.paymentGatewayRules: false",
    ],
    description:
      "Detects Adyen `AQE...` API keys, HMAC keys, and credentials (CRITICAL for live, LOW for test/sandbox) while exempting public `ADYEN_CLIENT_KEY`.",
  },
  {
    id: "SEC_PAY_CASHFREE_SECRET",
    name: "Cashfree live or sandbox client secret",
    family: "paymentGateways",
    cwe: "CWE-798",
    defaultSeverity: "CRITICAL",
    languages: ["env", "typescript", "javascript", "python"],
    disableKeys: [
      'disabledRules: ["SEC_PAY_CASHFREE_SECRET"]',
      "rules.paymentGateways: false",
      "rules.paymentGatewayRules: false",
    ],
    description:
      "Detects Cashfree `cfsk_ma_prod_` / `cfsk_ma_test_` client secrets (CRITICAL for live, LOW for sandbox) while exempting `CASHFREE_APP_ID`.",
  },
  // ── Data Platform & Analytics Credential Rules (`src/lib/rules/data-platform-rules.ts`) ──
  {
    id: "SEC_DATA_DATABRICKS_TOKEN",
    name: "Databricks personal access token",
    family: "dataPlatforms",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["env", "python", "typescript", "javascript", "yaml", "config"],
    disableKeys: [
      'disabledRules: ["SEC_DATA_DATABRICKS_TOKEN"]',
      "rules.dataPlatforms: false",
      "rules.dataPlatformRules: false",
    ],
    description:
      "Flags Databricks Personal Access Tokens (`dapi...`, `DATABRICKS_TOKEN`, `.databrickscfg` `token`).",
  },
  {
    id: "SEC_DATA_SNOWFLAKE_CREDENTIALS",
    name: "Snowflake connection string password",
    family: "dataPlatforms",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["env", "python", "java", "typescript", "javascript", "yaml", "config"],
    disableKeys: [
      'disabledRules: ["SEC_DATA_SNOWFLAKE_CREDENTIALS"]',
      "rules.dataPlatforms: false",
      "rules.dataPlatformRules: false",
    ],
    description:
      "Flags Snowflake connection URIs, JDBC URLs, ODBC connection strings, and env vars carrying embedded passwords.",
  },
  {
    id: "SEC_DATA_ELASTICSEARCH_KEY",
    name: "Elasticsearch API key or cluster password",
    family: "dataPlatforms",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["env", "typescript", "javascript", "python", "yaml", "shell"],
    disableKeys: [
      'disabledRules: ["SEC_DATA_ELASTICSEARCH_KEY"]',
      "rules.dataPlatforms: false",
      "rules.dataPlatformRules: false",
    ],
    description:
      "Flags Elasticsearch `Authorization: ApiKey` headers, Base64 API keys, and Elastic cluster credential variables.",
  },
  {
    id: "SEC_DATA_KAFKA_SASL_CREDENTIALS",
    name: "Kafka SASL username/password pair",
    family: "dataPlatforms",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["properties", "env", "yaml", "typescript", "javascript", "python"],
    disableKeys: [
      'disabledRules: ["SEC_DATA_KAFKA_SASL_CREDENTIALS"]',
      "rules.dataPlatforms: false",
      "rules.dataPlatformRules: false",
    ],
    description:
      "Flags hardcoded Kafka `sasl.jaas.config` and paired SASL username/password credentials.",
  },
  {
    id: "SEC_DATA_MONGODB_ATLAS_KEY",
    name: "MongoDB Atlas programmatic API key",
    family: "dataPlatforms",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["env", "shell", "terraform", "typescript", "javascript", "python"],
    disableKeys: [
      'disabledRules: ["SEC_DATA_MONGODB_ATLAS_KEY"]',
      "rules.dataPlatforms: false",
      "rules.dataPlatformRules: false",
    ],
    description:
      "Flags MongoDB Atlas private programmatic API keys while ignoring public keys alone.",
  },
  {
    id: "SEC_DATA_PLANETSCALE_TOKEN",
    name: "PlanetScale service token or branch password",
    family: "dataPlatforms",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["env", "typescript", "javascript", "python", "yaml"],
    disableKeys: [
      'disabledRules: ["SEC_DATA_PLANETSCALE_TOKEN"]',
      "rules.dataPlatforms: false",
      "rules.dataPlatformRules: false",
    ],
    description:
      "Flags PlanetScale service tokens (`pscale_tkn_`), branch passwords (`pscale_pw_`), OAuth tokens, and `.psdb.cloud` URIs with passwords.",
  },
  {
    id: "SEC_DATA_SUPABASE_SERVICE_ROLE_JWT",
    name: "Supabase service role JWT or secret key",
    family: "dataPlatforms",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["env", "typescript", "javascript", "python", "yaml"],
    disableKeys: [
      'disabledRules: ["SEC_DATA_SUPABASE_SERVICE_ROLE_JWT"]',
      "rules.dataPlatforms: false",
      "rules.dataPlatformRules: false",
    ],
    description:
      "Flags Supabase `service_role` JWTs and `sb_secret_` keys that bypass Row Level Security while ignoring public `anon` keys.",
  },
  // ── Package & Container Registry Tokens (`src/lib/rules/registry-token-rules.ts`) ──
  {
    id: "SEC_REGISTRY_PYPI_TOKEN",
    name: "PyPI Upload Token Exposed",
    family: "registryTokens",
    cwe: "CWE-798",
    defaultSeverity: "CRITICAL",
    languages: ["All Source Files", ".pypirc"],
    disableKeys: ['disabledRules: ["SEC_REGISTRY_PYPI_TOKEN"]', "rules.registryTokens: false"],
    description:
      "Detects PyPI upload tokens (`pypi-*`, `.pypirc` passwords) flagged as supply-chain risk.",
  },
  {
    id: "SEC_REGISTRY_RUBYGEMS_KEY",
    name: "RubyGems API Key Exposed",
    family: "registryTokens",
    cwe: "CWE-798",
    defaultSeverity: "CRITICAL",
    languages: ["All Source Files", ".gem/credentials"],
    disableKeys: ['disabledRules: ["SEC_REGISTRY_RUBYGEMS_KEY"]', "rules.registryTokens: false"],
    description:
      "Detects RubyGems API keys (`rubygems_*`, `.gem/credentials`) flagged as supply-chain risk.",
  },
  {
    id: "SEC_REGISTRY_NUGET_KEY",
    name: "NuGet Publish API Key Exposed",
    family: "registryTokens",
    cwe: "CWE-798",
    defaultSeverity: "CRITICAL",
    languages: ["All Source Files", "NuGet.config"],
    disableKeys: ['disabledRules: ["SEC_REGISTRY_NUGET_KEY"]', "rules.registryTokens: false"],
    description:
      "Detects NuGet API keys (`oy2*`, `NuGet.config` `ClearTextPassword`, `NUGET_API_KEY`) flagged as supply-chain risk.",
  },
  {
    id: "SEC_REGISTRY_CRATES_IO_TOKEN",
    name: "crates.io Publish Token Exposed",
    family: "registryTokens",
    cwe: "CWE-798",
    defaultSeverity: "CRITICAL",
    languages: ["All Source Files", ".cargo/credentials.toml"],
    disableKeys: ['disabledRules: ["SEC_REGISTRY_CRATES_IO_TOKEN"]', "rules.registryTokens: false"],
    description:
      "Detects crates.io tokens (`cio*`, `CARGO_REGISTRY_TOKEN`, `.cargo/credentials`) flagged as supply-chain risk.",
  },
  {
    id: "SEC_REGISTRY_DOCKER_HUB_TOKEN",
    name: "Docker Hub Personal Access Token Exposed",
    family: "registryTokens",
    cwe: "CWE-798",
    defaultSeverity: "CRITICAL",
    languages: ["All Source Files", ".docker/config.json"],
    disableKeys: [
      'disabledRules: ["SEC_REGISTRY_DOCKER_HUB_TOKEN"]',
      "rules.registryTokens: false",
    ],
    description:
      "Detects Docker Hub PATs (`dckr_pat_*`, `DOCKER_HUB_TOKEN`, `.docker/config.json`) flagged as supply-chain risk.",
  },
  {
    id: "SEC_REGISTRY_PACKAGIST_TOKEN",
    name: "Packagist Publish Token Exposed",
    family: "registryTokens",
    cwe: "CWE-798",
    defaultSeverity: "CRITICAL",
    languages: ["All Source Files", "Composer Configs"],
    disableKeys: ['disabledRules: ["SEC_REGISTRY_PACKAGIST_TOKEN"]', "rules.registryTokens: false"],
    description:
      "Detects Packagist tokens (`PACKAGIST_TOKEN`, `PACKAGIST_API_TOKEN`, `composer config` / `packagist.org` bearer) flagged as supply-chain risk.",
  },
  // ── AI Platform API Key Rules (`src/lib/rules/ai-platform-key-rules.ts`) ────
  {
    id: "SEC_AI_HUGGINGFACE_TOKEN",
    name: "Hugging Face User Access Token Exposed",
    family: "aiPlatformKeys",
    cwe: "CWE-798",
    defaultSeverity: "CRITICAL",
    languages: ["Python", "Jupyter Notebooks", "TypeScript", "JavaScript", "Configs"],
    disableKeys: ['disabledRules: ["SEC_AI_HUGGINGFACE_TOKEN"]', "rules.aiPlatformKeys: false"],
    description:
      "Detects Hugging Face user access tokens (`hf_*` and `HF_TOKEN`/`HUGGINGFACEHUB_API_TOKEN`) with spend risk notes.",
  },
  {
    id: "SEC_AI_COHERE_KEY",
    name: "Cohere API Key Exposed",
    family: "aiPlatformKeys",
    cwe: "CWE-798",
    defaultSeverity: "CRITICAL",
    languages: ["Python", "Jupyter Notebooks", "TypeScript", "JavaScript", "Configs"],
    disableKeys: ['disabledRules: ["SEC_AI_COHERE_KEY"]', "rules.aiPlatformKeys: false"],
    description:
      "Detects Cohere API keys (`COHERE_API_KEY`, `CO_API_KEY`, `cohere.Client`) with billing/spend risk remediation.",
  },
  {
    id: "SEC_AI_REPLICATE_TOKEN",
    name: "Replicate API Token Exposed",
    family: "aiPlatformKeys",
    cwe: "CWE-798",
    defaultSeverity: "CRITICAL",
    languages: ["Python", "Jupyter Notebooks", "TypeScript", "JavaScript", "Configs"],
    disableKeys: ['disabledRules: ["SEC_AI_REPLICATE_TOKEN"]', "rules.aiPlatformKeys: false"],
    description:
      "Detects Replicate API tokens (`r8_*` and `REPLICATE_API_TOKEN`) with GPU spend risk warnings.",
  },
  {
    id: "SEC_AI_MISTRAL_KEY",
    name: "Mistral API Key Exposed",
    family: "aiPlatformKeys",
    cwe: "CWE-798",
    defaultSeverity: "CRITICAL",
    languages: ["Python", "Jupyter Notebooks", "TypeScript", "JavaScript", "Configs"],
    disableKeys: ['disabledRules: ["SEC_AI_MISTRAL_KEY"]', "rules.aiPlatformKeys: false"],
    description:
      "Detects Mistral API keys (`MISTRAL_API_KEY`, `Mistral(api_key=...)`) with spend risk remediation.",
  },
  {
    id: "SEC_AI_PERPLEXITY_KEY",
    name: "Perplexity API Key Exposed",
    family: "aiPlatformKeys",
    cwe: "CWE-798",
    defaultSeverity: "CRITICAL",
    languages: ["Python", "Jupyter Notebooks", "TypeScript", "JavaScript", "Configs"],
    disableKeys: ['disabledRules: ["SEC_AI_PERPLEXITY_KEY"]', "rules.aiPlatformKeys: false"],
    description:
      "Detects Perplexity API keys (`pplx-*` and `PERPLEXITY_API_KEY`) with spend risk remediation.",
  },
  {
    id: "SEC_AI_ELEVENLABS_KEY",
    name: "ElevenLabs API Key Exposed",
    family: "aiPlatformKeys",
    cwe: "CWE-798",
    defaultSeverity: "CRITICAL",
    languages: ["Python", "Jupyter Notebooks", "TypeScript", "JavaScript", "Configs"],
    disableKeys: ['disabledRules: ["SEC_AI_ELEVENLABS_KEY"]', "rules.aiPlatformKeys: false"],
    description:
      "Detects ElevenLabs API keys (`ELEVENLABS_API_KEY`, `xi-api-key`, `ElevenLabs`, `sk_*` with context).",
  },
  // ── Monitoring, Search & Analytics Admin Keys (`src/lib/rules/monitoring-key-rules.ts`) ──
  {
    id: "SEC_MONITORING_NEW_RELIC_USER_KEY",
    name: "New Relic User API Key Exposed",
    family: "monitoringKeys",
    cwe: "CWE-798",
    defaultSeverity: "CRITICAL",
    languages: ["All Source & Config Files"],
    disableKeys: [
      'disabledRules: ["SEC_MONITORING_NEW_RELIC_USER_KEY"]',
      "rules.monitoringKeys: false",
    ],
    description:
      "Detects privileged New Relic user keys (`NRAK-*`), ignoring public browser license keys (`NRJS-*`).",
  },
  {
    id: "SEC_MONITORING_SENTRY_AUTH_TOKEN",
    name: "Sentry Auth Token Exposed",
    family: "monitoringKeys",
    cwe: "CWE-798",
    defaultSeverity: "CRITICAL",
    languages: ["All Source & Config Files"],
    disableKeys: [
      'disabledRules: ["SEC_MONITORING_SENTRY_AUTH_TOKEN"]',
      "rules.monitoringKeys: false",
    ],
    description:
      "Detects Sentry org/user auth tokens (`sntrys_`, `sntryu_`, `SENTRY_AUTH_TOKEN`), ignoring public Sentry DSNs.",
  },
  {
    id: "SEC_MONITORING_HONEYCOMB_API_KEY",
    name: "Honeycomb API Key Exposed",
    family: "monitoringKeys",
    cwe: "CWE-798",
    defaultSeverity: "CRITICAL",
    languages: ["All Source & Config Files"],
    disableKeys: [
      'disabledRules: ["SEC_MONITORING_HONEYCOMB_API_KEY"]',
      "rules.monitoringKeys: false",
    ],
    description:
      "Detects Honeycomb API/admin keys (`hcaik_`, `hcmik_`, `HONEYCOMB_API_KEY`, `x-honeycomb-team`).",
  },
  {
    id: "SEC_MONITORING_MAPBOX_SECRET_TOKEN",
    name: "Mapbox Secret Access Token Exposed",
    family: "monitoringKeys",
    cwe: "CWE-798",
    defaultSeverity: "CRITICAL",
    languages: ["All Source & Config Files"],
    disableKeys: [
      'disabledRules: ["SEC_MONITORING_MAPBOX_SECRET_TOKEN"]',
      "rules.monitoringKeys: false",
    ],
    description:
      "Detects privileged Mapbox `sk.*` secret tokens while ignoring public browser `pk.*` tokens.",
  },
  {
    id: "SEC_MONITORING_ALGOLIA_ADMIN_KEY",
    name: "Algolia Admin API Key Exposed",
    family: "monitoringKeys",
    cwe: "CWE-798",
    defaultSeverity: "CRITICAL",
    languages: ["All Source & Config Files"],
    disableKeys: [
      'disabledRules: ["SEC_MONITORING_ALGOLIA_ADMIN_KEY"]',
      "rules.monitoringKeys: false",
    ],
    description: "Detects Algolia admin API keys while ignoring public search-only keys.",
  },
  {
    id: "SEC_MONITORING_MIXPANEL_SERVICE_SECRET",
    name: "Mixpanel Service Account Secret Exposed",
    family: "monitoringKeys",
    cwe: "CWE-798",
    defaultSeverity: "CRITICAL",
    languages: ["All Source & Config Files"],
    disableKeys: [
      'disabledRules: ["SEC_MONITORING_MIXPANEL_SERVICE_SECRET"]',
      "rules.monitoringKeys: false",
    ],
    description:
      "Detects Mixpanel service account and API secrets while ignoring public project tokens.",
  },
  {
    id: "SEC_MONITORING_LAUNCHDARKLY_SDK_KEY",
    name: "LaunchDarkly Server SDK Key Exposed",
    family: "monitoringKeys",
    cwe: "CWE-798",
    defaultSeverity: "CRITICAL",
    languages: ["All Source & Config Files"],
    disableKeys: [
      'disabledRules: ["SEC_MONITORING_LAUNCHDARKLY_SDK_KEY"]',
      "rules.monitoringKeys: false",
    ],
    description:
      "Detects LaunchDarkly `sdk-*` server SDK keys while ignoring `mob-*` mobile/client IDs.",
  },
  {
    id: "SEC_MONITORING_POSTHOG_PERSONAL_KEY",
    name: "PostHog Personal API Key Exposed",
    family: "monitoringKeys",
    cwe: "CWE-798",
    defaultSeverity: "CRITICAL",
    languages: ["All Source & Config Files"],
    disableKeys: [
      'disabledRules: ["SEC_MONITORING_POSTHOG_PERSONAL_KEY"]',
      "rules.monitoringKeys: false",
    ],
    description:
      "Detects PostHog `phx_*` personal API keys while ignoring `phc_*` public event capture keys.",
  },
  // ── Pre-Signed URL & SAS Rules (`src/lib/rules/presigned-url-rules.ts`) ────
  {
    id: "SEC_AWS_PRESIGNED_URL",
    name: "Committed AWS Pre-Signed Storage URL",
    family: "presignedUrls",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["All Source & Config Files"],
    disableKeys: [
      'disabledRules: ["SEC_AWS_PRESIGNED_URL"]',
      "rules.presignedUrls: false",
      "presignedUrlRulesEnabled: false",
    ],
    description:
      "Detects AWS pre-signed URLs (`X-Amz-Signature` / `AWSAccessKeyId`), downgrading expired links to LOW and raising long-lived/non-expiring links to CRITICAL with signature masking.",
  },
  {
    id: "SEC_GCP_SIGNED_URL",
    name: "Committed Google Cloud Signed URL",
    family: "presignedUrls",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["All Source & Config Files"],
    disableKeys: [
      'disabledRules: ["SEC_GCP_SIGNED_URL"]',
      "rules.presignedUrls: false",
      "presignedUrlRulesEnabled: false",
    ],
    description:
      "Detects Google Cloud Storage signed URLs (`X-Goog-Signature` or `GoogleAccessId`), adjusting severity by expiration status and masking signatures.",
  },
  {
    id: "SEC_AZURE_SAS_TOKEN",
    name: "Committed Azure Shared Access Signature (SAS)",
    family: "presignedUrls",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["All Source & Config Files"],
    disableKeys: [
      'disabledRules: ["SEC_AZURE_SAS_TOKEN"]',
      "rules.presignedUrls: false",
      "presignedUrlRulesEnabled: false",
    ],
    description:
      "Detects Azure SAS query strings (`sig=`, `sv=`, `se=`), ignoring unrelated `?sig=` URLs, parsing `se=`/`st=` expiry, and masking SAS signatures.",
  },
  // ── Source Map Rules (`src/lib/rules/sourcemap-rules.ts`) ──────────────────
  {
    id: "SEC_SOURCEMAP_SOURCES_CONTENT_SECRET",
    name: "Secret Embedded in Source Map sourcesContent",
    family: "sourceMaps",
    cwe: "CWE-312",
    defaultSeverity: "HIGH",
    languages: ["Source Maps (*.map)"],
    disableKeys: [
      'disabledRules: ["SEC_SOURCEMAP_SOURCES_CONTENT_SECRET"]',
      "rules.sourceMaps: false",
      "sourceMapRulesEnabled: false",
    ],
    description:
      "Scans embedded `sourcesContent` inside `.map` build files and flags secrets with the original source filename.",
  },
  {
    id: "SEC_SOURCEMAP_SOURCES_CONTENT_DISCLOSURE",
    name: "Source Code Embedded in Committed Source Map",
    family: "sourceMaps",
    cwe: "CWE-540",
    defaultSeverity: "LOW",
    languages: ["Source Maps (*.map)"],
    disableKeys: [
      'disabledRules: ["SEC_SOURCEMAP_SOURCES_CONTENT_DISCLOSURE"]',
      "rules.sourceMaps: false",
      "sourceMapRulesEnabled: false",
    ],
    description:
      "Low-severity notice when committed `.map` files embed unminified `sourcesContent` in build output.",
  },
  {
    id: "SEC_SOURCEMAP_NO_SOURCES_CONTENT",
    name: "Committed Source Map Without sourcesContent",
    family: "sourceMaps",
    cwe: "CWE-540",
    defaultSeverity: "LOW",
    languages: ["Source Maps (*.map)"],
    disableKeys: [
      'disabledRules: ["SEC_SOURCEMAP_NO_SOURCES_CONTENT"]',
      "rules.sourceMaps: false",
      "sourceMapRulesEnabled: false",
    ],
    description: "Low-severity notice when committed `.map` files exist without `sourcesContent`.",
  },
  // ── IDE Config Secret Rules (`src/lib/rules/ide-config-rules.ts`) ───────────
  {
    id: "SEC_IDE_CONFIG_SECRET",
    name: "Hardcoded Credential in IDE Launch or Run Configuration",
    family: "ideConfig",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: [
      "VS Code JSONC (.vscode/launch.json, .vscode/settings.json)",
      "JetBrains XML (.idea)",
    ],
    disableKeys: [
      'disabledRules: ["SEC_IDE_CONFIG_SECRET"]',
      "rules.ideConfig: false",
      "ideConfigRulesEnabled: false",
    ],
    description:
      "Detects secrets in `env`, `envFile`, and launch/VM argument values across `.vscode/launch.json`, `.vscode/settings.json`, and `.idea` XML run configurations while ignoring plain `.env` file path references.",
  },
  // ── Log & Debug Output Rules (`src/lib/rules/log-file-rules.ts`) ──────────
  {
    id: "SEC_LOG_SECRET_EXPOSURE",
    name: "Secret or Sensitive Header Exposed in Committed Log File",
    family: "logFiles",
    cwe: "CWE-532",
    defaultSeverity: "HIGH",
    languages: ["logs (npm-debug.log, yarn-error.log, *.log)"],
    disableKeys: [
      'disabledRules: ["SEC_LOG_SECRET_EXPOSURE"]',
      "rules.logFiles: false",
      "logFileRulesEnabled: false",
    ],
    description:
      "Scans committed `*.log`, `npm-debug.log`, and `yarn-error.log` files (with head/tail size-cap sampling) for secrets, Authorization headers, session cookies, and database connection strings, recommending `.gitignore` entries.",
  },
  // ── Embedded, Arduino/ESP32, MQTT & Home Assistant Rules (`src/lib/rules/iot-embedded-rules.ts`) ──
  {
    id: "SEC_IOT_WIFI_CREDENTIALS",
    name: "Hardcoded WiFi SSID or Password in Embedded Sketch / Config",
    family: "iotEmbedded",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["arduino", "c", "cpp", "yaml (esphome)", "python (micropython)"],
    disableKeys: [
      'disabledRules: ["SEC_IOT_WIFI_CREDENTIALS"]',
      "rules.iotEmbedded: false",
      "iotEmbeddedRulesEnabled: false",
    ],
    description:
      "Detects hardcoded WiFi SSID and password literals in Arduino/ESP32 sketches and ESPHome configs while ignoring placeholders and `!secret` references.",
  },
  {
    id: "SEC_IOT_MQTT_CREDENTIALS",
    name: "Hardcoded MQTT Broker Password, URL Credentials, or Device Token",
    family: "iotEmbedded",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["arduino", "c", "cpp", "python", "yaml"],
    disableKeys: [
      'disabledRules: ["SEC_IOT_MQTT_CREDENTIALS"]',
      "rules.iotEmbedded: false",
      "iotEmbeddedRulesEnabled: false",
    ],
    description:
      "Detects `mqtt://`/`mqtts://` URLs with embedded passwords, MQTT password constants, and IoT device tokens.",
  },
  {
    id: "SEC_IOT_HASS_SECRETS_YAML",
    name: "Committed Home Assistant / ESPHome secrets.yaml Credentials",
    family: "iotEmbedded",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["yaml (secrets.yaml)"],
    disableKeys: [
      'disabledRules: ["SEC_IOT_HASS_SECRETS_YAML"]',
      "rules.iotEmbedded: false",
      "iotEmbeddedRulesEnabled: false",
    ],
    description:
      "Flags populated entries in committed `secrets.yaml` files while ignoring empty strings and placeholders.",
  },
  // ── Data Science Credential Rules (`src/lib/rules/data-science-credential-rules.ts`) ──
  {
    id: "SEC_DS_KAGGLE_CREDENTIALS",
    name: "Kaggle API Token or kaggle.json Credentials Exposed",
    family: "dataScience",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["json (kaggle.json)", "python", "shell", "dotenv"],
    disableKeys: [
      'disabledRules: ["SEC_DS_KAGGLE_CREDENTIALS"]',
      "rules.dataScience: false",
      "dataScienceRulesEnabled: false",
    ],
    description: "Detects `kaggle.json` keys and `KAGGLE_KEY` literals with Kaggle rotation links.",
  },
  {
    id: "SEC_DS_WANDB_KEY",
    name: "Weights & Biases (W&B) API Key Exposed",
    family: "dataScience",
    cwe: "CWE-798",
    defaultSeverity: "CRITICAL",
    languages: ["python", "shell", "dotenv"],
    disableKeys: [
      'disabledRules: ["SEC_DS_WANDB_KEY"]',
      "rules.dataScience: false",
      "dataScienceRulesEnabled: false",
    ],
    description: "Detects `wandb_v1_` tokens, `WANDB_API_KEY`, and `wandb.login(key=...)`.",
  },
  {
    id: "SEC_DS_COMET_KEY",
    name: "Comet ML API Key Exposed",
    family: "dataScience",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["python", "ini (.comet.config)", "shell"],
    disableKeys: [
      'disabledRules: ["SEC_DS_COMET_KEY"]',
      "rules.dataScience: false",
      "dataScienceRulesEnabled: false",
    ],
    description: "Detects `COMET_API_KEY`, `.comet.config`, and `comet_ml` SDK API keys.",
  },
  {
    id: "SEC_DS_MLFLOW_CREDENTIALS",
    name: "MLflow Tracking Token or Password Exposed",
    family: "dataScience",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["python", "shell", "dotenv"],
    disableKeys: [
      'disabledRules: ["SEC_DS_MLFLOW_CREDENTIALS"]',
      "rules.dataScience: false",
      "dataScienceRulesEnabled: false",
    ],
    description:
      "Detects `MLFLOW_TRACKING_TOKEN`, `MLFLOW_TRACKING_PASSWORD`, and URI credentials.",
  },
  {
    id: "SEC_DS_RENVIRON_SECRET",
    name: "Secret or Token Exposed in .Renviron File",
    family: "dataScience",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["r (.Renviron)"],
    disableKeys: [
      'disabledRules: ["SEC_DS_RENVIRON_SECRET"]',
      "rules.dataScience: false",
      "dataScienceRulesEnabled: false",
    ],
    description:
      "Flags populated secrets in committed `.Renviron` files while ignoring empty variables.",
  },
  // ── Legacy Service Credential Rules (`src/lib/rules/legacy-credential-rules.ts`) ──
  {
    id: "SEC_LEGACY_MAIL_CREDENTIALS",
    name: "Hardcoded SMTP / Nodemailer Authentication Password",
    family: "legacyCredentials",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["python", "javascript", "typescript"],
    disableKeys: [
      'disabledRules: ["SEC_LEGACY_MAIL_CREDENTIALS"]',
      "rules.legacyCredentials: false",
      "legacyCredentialRulesEnabled: false",
    ],
    description:
      "Detects hardcoded literal SMTP passwords passed to `smtplib.login()` or `nodemailer` transport configs.",
  },
  {
    id: "SEC_LEGACY_LDAP_BIND_PASSWORD",
    name: "Hardcoded LDAP Bind Password",
    family: "legacyCredentials",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["shell", "python", "javascript", "typescript"],
    disableKeys: [
      'disabledRules: ["SEC_LEGACY_LDAP_BIND_PASSWORD"]',
      "rules.legacyCredentials: false",
      "legacyCredentialRulesEnabled: false",
    ],
    description:
      "Detects literal LDAP bind passwords in `simple_bind_s()`, `client.bind()`, `ldapsearch -w`, and `LDAP_BIND_PASSWORD`.",
  },
  {
    id: "SEC_LEGACY_FTP_URL_CREDENTIALS",
    name: "FTP / SFTP URL or Client Login With Embedded Password",
    family: "legacyCredentials",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["shell", "python", "javascript", "typescript"],
    disableKeys: [
      'disabledRules: ["SEC_LEGACY_FTP_URL_CREDENTIALS"]',
      "rules.legacyCredentials: false",
      "legacyCredentialRulesEnabled: false",
    ],
    description:
      "Detects literal passwords embedded in `ftp://` / `sftp://` URLs and Python `ftplib.login()` calls.",
  },
  {
    id: "SEC_LEGACY_RSYNC_PASSWORD",
    name: "Hardcoded Rsync Password Setting",
    family: "legacyCredentials",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["shell", "python", "javascript", "typescript"],
    disableKeys: [
      'disabledRules: ["SEC_LEGACY_RSYNC_PASSWORD"]',
      "rules.legacyCredentials: false",
      "legacyCredentialRulesEnabled: false",
    ],
    description:
      "Detects literal `RSYNC_PASSWORD` assignments, `--password=` arguments, and `rsync://` URL credentials.",
  },
  {
    id: "SEC_LEGACY_CURL_CREDENTIALS",
    name: "Hardcoded Credentials in curl -u / --user Command",
    family: "legacyCredentials",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["shell", "python", "javascript", "typescript"],
    disableKeys: [
      'disabledRules: ["SEC_LEGACY_CURL_CREDENTIALS"]',
      "rules.legacyCredentials: false",
      "legacyCredentialRulesEnabled: false",
    ],
    description: "Detects literal `user:password` credentials passed via `curl -u` or `--user`.",
  },
  // ── Shell & Editor History File Rules (`src/lib/rules/history-file-rules.ts`) ──
  {
    id: "SEC_HISTORY_FILE_COMMITTED",
    name: "Committed Shell or Editor History File",
    family: "historyFiles",
    cwe: "CWE-532",
    defaultSeverity: "HIGH",
    languages: ["history (.bash_history, .zsh_history, .python_history, .viminfo)"],
    disableKeys: [
      'disabledRules: ["SEC_HISTORY_FILE_COMMITTED"]',
      "rules.historyFiles: false",
      "historyFileRulesEnabled: false",
    ],
    description:
      "Flags committed `.bash_history`, `.zsh_history`, `.python_history`, and `.viminfo` files at HIGH severity even without secret matches and recommends `.gitignore` exclusions.",
  },
  {
    id: "SEC_HISTORY_FILE_SECRET",
    name: "Credential or Token Exposed in Committed History File",
    family: "historyFiles",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["history (.bash_history, .zsh_history, .python_history, .viminfo)"],
    disableKeys: [
      'disabledRules: ["SEC_HISTORY_FILE_SECRET"]',
      "rules.historyFiles: false",
      "historyFileRulesEnabled: false",
    ],
    description:
      "Scans committed `.bash_history`, `.zsh_history`, `.python_history`, and `.viminfo` files line by line for exposed tokens, passwords, Authorization headers, and connection strings.",
  },
  // ── Web Server Config Rules (`src/lib/rules/webserver-rules.ts`) ──────────
  {
    id: "SEC_WEBSERVER_DIR_LISTING",
    name: "Web Server Directory Listing Enabled",
    family: "webserver",
    cwe: "CWE-548",
    defaultSeverity: "MEDIUM",
    languages: ["nginx", "apache"],
    disableKeys: [
      'disabledRules: ["SEC_WEBSERVER_DIR_LISTING"]',
      "rules.webserver: false",
      "webserverRulesEnabled: false",
    ],
    description:
      "Flags `autoindex on;` in nginx configs and `Options +Indexes` / `All` in Apache configs.",
  },
  {
    id: "SEC_WEBSERVER_VERSION_DISCLOSURE",
    name: "Web Server Version Disclosure Enabled",
    family: "webserver",
    cwe: "CWE-200",
    defaultSeverity: "MEDIUM",
    languages: ["nginx", "apache"],
    disableKeys: [
      'disabledRules: ["SEC_WEBSERVER_VERSION_DISCLOSURE"]',
      "rules.webserver: false",
      "webserverRulesEnabled: false",
    ],
    description:
      "Flags `server_tokens on;` / missing `server_tokens off;` in nginx and non-`Prod` `ServerTokens` or enabled `ServerSignature` in Apache.",
  },
  {
    id: "SEC_WEBSERVER_OUTDATED_TLS",
    name: "Web Server Outdated TLS Protocol Enabled",
    family: "webserver",
    cwe: "CWE-326",
    defaultSeverity: "HIGH",
    languages: ["nginx", "apache"],
    disableKeys: [
      'disabledRules: ["SEC_WEBSERVER_OUTDATED_TLS"]',
      "rules.webserver: false",
      "webserverRulesEnabled: false",
    ],
    description:
      "Detects SSLv2, SSLv3, TLSv1, or TLSv1.1 enabled in nginx `ssl_protocols` or Apache `SSLProtocol`.",
  },
  {
    id: "SEC_WEBSERVER_WEAK_CIPHERS",
    name: "Web Server Weak TLS Cipher Suite Configured",
    family: "webserver",
    cwe: "CWE-327",
    defaultSeverity: "HIGH",
    languages: ["nginx", "apache"],
    disableKeys: [
      'disabledRules: ["SEC_WEBSERVER_WEAK_CIPHERS"]',
      "rules.webserver: false",
      "webserverRulesEnabled: false",
    ],
    description:
      "Flags weak or deprecated ciphers (RC4, 3DES, MD5, NULL, EXPORT, ADH) in `ssl_ciphers` / `SSLCipherSuite`.",
  },
  {
    id: "SEC_WEBSERVER_MISSING_HEADERS",
    name: "Web Server Missing Security Response Headers",
    family: "webserver",
    cwe: "CWE-693",
    defaultSeverity: "MEDIUM",
    languages: ["nginx", "apache"],
    disableKeys: [
      'disabledRules: ["SEC_WEBSERVER_MISSING_HEADERS"]',
      "rules.webserver: false",
      "webserverRulesEnabled: false",
    ],
    description:
      "Detects server/virtualhost blocks missing `X-Content-Type-Options`, `X-Frame-Options`, or `Strict-Transport-Security`.",
  },
  {
    id: "SEC_WEBSERVER_UNTRUSTED_PROXY_IP_HEADER",
    name: "Proxy Forwarding Client IP Headers Without Trusted-Proxy Limit",
    family: "webserver",
    cwe: "CWE-348",
    defaultSeverity: "HIGH",
    languages: ["nginx", "apache"],
    disableKeys: [
      'disabledRules: ["SEC_WEBSERVER_UNTRUSTED_PROXY_IP_HEADER"]',
      "rules.webserver: false",
      "webserverRulesEnabled: false",
    ],
    description:
      "Detects nginx `proxy_set_header` / `real_ip_header` without `set_real_ip_from` CIDR restrictions and Apache `RemoteIPHeader` / forwarded `RequestHeader` without `RemoteIPTrustedProxy`.",
  },
  // ── gRPC Transport & Authentication Rules (`src/lib/rules/grpc-rules.ts`) ────
  {
    id: "SEC_GRPC_PLAINTEXT_CHANNEL",
    name: "Plaintext gRPC Client Channel",
    family: "grpc",
    cwe: "CWE-319",
    defaultSeverity: "HIGH",
    languages: ["python", "go", "java", "javascript", "typescript"],
    disableKeys: [
      'disabledRules: ["SEC_GRPC_PLAINTEXT_CHANNEL"]',
      "rules.grpc: false",
      "grpcRulesEnabled: false",
    ],
    description:
      "Detects plaintext gRPC channels (`grpc.insecure_channel`, `grpc.WithInsecure`, `insecure.NewCredentials`, `.usePlaintext()`, `credentials.createInsecure()`). Loopback targets are lowered to LOW or skipped via `rules.grpc.loopbackBehavior`.",
  },
  {
    id: "SEC_GRPC_SERVER_NO_TLS",
    name: "gRPC Server Missing TLS Credentials",
    family: "grpc",
    cwe: "CWE-319",
    defaultSeverity: "HIGH",
    languages: ["python", "go", "java", "javascript", "typescript"],
    disableKeys: [
      'disabledRules: ["SEC_GRPC_SERVER_NO_TLS"]',
      "rules.grpc: false",
      "grpcRulesEnabled: false",
    ],
    description:
      "Detects gRPC servers accepting unencrypted connections (`add_insecure_port`, `grpc.NewServer()` without `grpc.Creds`, `ServerBuilder` without `useTransportSecurity`, `ServerCredentials.createInsecure`).",
  },
  {
    id: "SEC_GRPC_NO_AUTH_INTERCEPTOR",
    name: "gRPC Server Missing Authentication Interceptor",
    family: "grpc",
    cwe: "CWE-306",
    defaultSeverity: "MEDIUM",
    languages: ["python", "go", "java", "javascript", "typescript"],
    disableKeys: [
      'disabledRules: ["SEC_GRPC_NO_AUTH_INTERCEPTOR"]',
      "rules.grpc: false",
      "grpcRulesEnabled: false",
    ],
    description:
      "Flags gRPC server setups lacking unary/stream/server authentication interceptors across Python grpcio, Go google.golang.org/grpc, Java grpc-java, and Node @grpc/grpc-js.",
  },
  // ── DNS & CDN Provider Token Rules (`src/lib/rules/dns-cdn-rules.ts`) ────
  {
    id: "SEC_DNS_CLOUDFLARE_TOKEN",
    name: "Exposed Cloudflare API Token or Global Key",
    family: "dnsCdn",
    cwe: "CWE-798",
    defaultSeverity: "CRITICAL",
    languages: ["dotenv", "typescript", "javascript", "python", "yaml"],
    disableKeys: [
      'disabledRules: ["SEC_DNS_CLOUDFLARE_TOKEN"]',
      "rules.dnsCdn: false",
      "dnsCdnRulesEnabled: false",
    ],
    description:
      "Detects Cloudflare API Tokens and Global API Keys while skipping non-secret Zone IDs and Account IDs.",
  },
  {
    id: "SEC_DNS_GODADDY_KEY",
    name: "Exposed GoDaddy API Key or Secret",
    family: "dnsCdn",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["dotenv", "typescript", "javascript", "python"],
    disableKeys: [
      'disabledRules: ["SEC_DNS_GODADDY_KEY"]',
      "rules.dnsCdn: false",
      "dnsCdnRulesEnabled: false",
    ],
    description:
      "Detects GoDaddy API keys/secrets and `sso-key` headers while skipping Shopper IDs and public domains.",
  },
  {
    id: "SEC_DNS_NAMECHEAP_KEY",
    name: "Exposed Namecheap API Key",
    family: "dnsCdn",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["dotenv", "typescript", "javascript", "python"],
    disableKeys: [
      'disabledRules: ["SEC_DNS_NAMECHEAP_KEY"]',
      "rules.dnsCdn: false",
      "dnsCdnRulesEnabled: false",
    ],
    description:
      "Detects Namecheap API keys using key-name/URL proximity while ignoring API usernames and client IPs.",
  },
  {
    id: "SEC_CDN_FASTLY_TOKEN",
    name: "Exposed Fastly API Token",
    family: "dnsCdn",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["dotenv", "typescript", "javascript", "python"],
    disableKeys: [
      'disabledRules: ["SEC_CDN_FASTLY_TOKEN"]',
      "rules.dnsCdn: false",
      "dnsCdnRulesEnabled: false",
    ],
    description:
      "Detects Fastly API tokens and `Fastly-Key` headers while skipping public Service IDs and hostnames.",
  },
  {
    id: "SEC_CDN_AKAMAI_EDGEGRID",
    name: "Exposed Akamai EdgeGrid Credentials",
    family: "dnsCdn",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: [".edgerc", "dotenv", "typescript", "javascript", "python"],
    disableKeys: [
      'disabledRules: ["SEC_CDN_AKAMAI_EDGEGRID"]',
      "rules.dnsCdn: false",
      "dnsCdnRulesEnabled: false",
    ],
    description:
      "Detects Akamai EdgeGrid `client_secret`, `access_token`, and `client_token` credentials while ignoring EdgeGrid host URLs.",
  },
  // ── Broker & Search Engine Credentials (`src/lib/rules/broker-search-rules.ts`) ─
  {
    id: "SEC_BROKER_AMQP_CREDENTIALS",
    name: "AMQP / AMQPS URL With Embedded Password",
    family: "brokerSearch",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["dotenv", "python", "javascript", "typescript", "yaml"],
    disableKeys: [
      'disabledRules: ["SEC_BROKER_AMQP_CREDENTIALS"]',
      "rules.brokerSearch: false",
      "brokerSearchRulesEnabled: false",
    ],
    description:
      "Detects `amqp://` and `amqps://` URLs with embedded credentials and masks the embedded password.",
  },
  {
    id: "SEC_BROKER_NATS_CREDENTIALS",
    name: "NATS Credential File (.creds), NKey Seed, or Auth URL",
    family: "brokerSearch",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["nats (.creds)", "dotenv", "python", "javascript", "typescript"],
    disableKeys: [
      'disabledRules: ["SEC_BROKER_NATS_CREDENTIALS"]',
      "rules.brokerSearch: false",
      "brokerSearchRulesEnabled: false",
    ],
    description:
      "Detects NATS `.creds` files, private NKey seeds (`SU...`), credentialed `nats://` URLs, and NATS tokens.",
  },
  {
    id: "SEC_SEARCH_MEILISEARCH_KEY",
    name: "Exposed Meilisearch Master/Admin or Search Key",
    family: "brokerSearch",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["dotenv", "typescript", "javascript", "python"],
    disableKeys: [
      'disabledRules: ["SEC_SEARCH_MEILISEARCH_KEY"]',
      "rules.brokerSearch: false",
      "brokerSearchRulesEnabled: false",
    ],
    description:
      "Detects Meilisearch master/admin API keys (`HIGH`) and reports search-only keys at lower severity (`LOW`).",
  },
  {
    id: "SEC_SEARCH_TYPESENSE_KEY",
    name: "Exposed Typesense Admin or Search-Only API Key",
    family: "brokerSearch",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["dotenv", "typescript", "javascript", "python"],
    disableKeys: [
      'disabledRules: ["SEC_SEARCH_TYPESENSE_KEY"]',
      "rules.brokerSearch: false",
      "brokerSearchRulesEnabled: false",
    ],
    description:
      "Detects Typesense admin/bootstrap keys (`HIGH`) and reports search-only keys at lower severity (`LOW`).",
  },
  // ── Auth Provider & CMS Secret Rules (`src/lib/rules/auth-cms-secrets-rules.ts`) ─
  {
    id: "SEC_AUTH_CLERK_SECRET_KEY",
    name: "Exposed Clerk Secret Key",
    family: "authCmsSecrets",
    cwe: "CWE-798",
    defaultSeverity: "CRITICAL",
    languages: ["dotenv", "typescript", "javascript", "python"],
    disableKeys: [
      'disabledRules: ["SEC_AUTH_CLERK_SECRET_KEY"]',
      "rules.authCmsSecrets: false",
      "authCmsSecretRulesEnabled: false",
    ],
    description:
      "Detects Clerk Backend Secret Keys (`CLERK_SECRET_KEY`, `sk_live_*`, `sk_test_*`) while skipping publishable browser keys (`pk_live_*`, `pk_test_*`).",
  },
  {
    id: "SEC_AUTH_COGNITO_CLIENT_SECRET",
    name: "Exposed AWS Cognito App Client Secret",
    family: "authCmsSecrets",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["dotenv", "typescript", "javascript", "python"],
    disableKeys: [
      'disabledRules: ["SEC_AUTH_COGNITO_CLIENT_SECRET"]',
      "rules.authCmsSecrets: false",
      "authCmsSecretRulesEnabled: false",
    ],
    description:
      "Detects AWS Cognito confidential App Client Secrets while ignoring public UserPoolId and ClientId identifiers.",
  },
  {
    id: "SEC_AUTH_KEYCLOAK_CLIENT_SECRET",
    name: "Exposed Keycloak Client Secret",
    family: "authCmsSecrets",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["dotenv", "json", "typescript", "javascript", "python"],
    disableKeys: [
      'disabledRules: ["SEC_AUTH_KEYCLOAK_CLIENT_SECRET"]',
      "rules.authCmsSecrets: false",
      "authCmsSecretRulesEnabled: false",
    ],
    description:
      "Detects Keycloak confidential client secrets while ignoring public client configurations and realm identifiers.",
  },
  {
    id: "SEC_CMS_CONTENTFUL_MANAGEMENT_TOKEN",
    name: "Exposed Contentful Management API Token",
    family: "authCmsSecrets",
    cwe: "CWE-798",
    defaultSeverity: "CRITICAL",
    languages: ["dotenv", "typescript", "javascript", "python"],
    disableKeys: [
      'disabledRules: ["SEC_CMS_CONTENTFUL_MANAGEMENT_TOKEN"]',
      "rules.authCmsSecrets: false",
      "authCmsSecretRulesEnabled: false",
    ],
    description:
      "Detects Contentful Content Management API tokens (`CFPAT-*`, `CONTENTFUL_MANAGEMENT_TOKEN`) while ignoring read-only delivery (`CDA`) and preview (`CPA`) keys.",
  },
  {
    id: "SEC_CMS_SANITY_TOKEN",
    name: "Exposed Sanity Write/Management API Token",
    family: "authCmsSecrets",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["dotenv", "typescript", "javascript", "python"],
    disableKeys: [
      'disabledRules: ["SEC_CMS_SANITY_TOKEN"]',
      "rules.authCmsSecrets: false",
      "authCmsSecretRulesEnabled: false",
    ],
    description:
      "Detects Sanity write/editor API tokens (`sk*`, `SANITY_API_TOKEN`) while skipping public project/dataset config and read-only tokens.",
  },
  {
    id: "SEC_CMS_STRAPI_API_TOKEN",
    name: "Exposed Strapi API Token",
    family: "authCmsSecrets",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["dotenv", "typescript", "javascript", "python"],
    disableKeys: [
      'disabledRules: ["SEC_CMS_STRAPI_API_TOKEN"]',
      "rules.authCmsSecrets: false",
      "authCmsSecretRulesEnabled: false",
    ],
    description:
      "Detects Strapi API and admin tokens (`STRAPI_API_TOKEN`, `STRAPI_ADMIN_TOKEN`) while skipping public URLs and read-only delivery tokens.",
  },
  // ── Cryptocurrency Exchange Credentials (`src/lib/rules/crypto-exchange-rules.ts`) ─
  {
    id: "SEC_EXCHANGE_BINANCE_CREDENTIALS",
    name: "Exposed Binance API Key or Secret",
    family: "cryptoExchanges",
    cwe: "CWE-798",
    defaultSeverity: "CRITICAL",
    languages: ["dotenv", "python", "javascript", "typescript", "yaml", "json"],
    disableKeys: [
      'disabledRules: ["SEC_EXCHANGE_BINANCE_CREDENTIALS"]',
      "rules.cryptoExchanges: false",
      "cryptoExchangeRulesEnabled: false",
    ],
    description:
      "Detects hardcoded Binance API keys and secrets (`BINANCE_API_KEY`, `BINANCE_API_SECRET`, Spot/Binance client constructors), elevating paired keys+secrets to CRITICAL and reporting key-only exposures at lower severity.",
  },
  {
    id: "SEC_EXCHANGE_COINBASE_CREDENTIALS",
    name: "Exposed Coinbase API Key or Secret",
    family: "cryptoExchanges",
    cwe: "CWE-798",
    defaultSeverity: "CRITICAL",
    languages: ["dotenv", "python", "javascript", "typescript", "yaml", "json"],
    disableKeys: [
      'disabledRules: ["SEC_EXCHANGE_COINBASE_CREDENTIALS"]',
      "rules.cryptoExchanges: false",
      "cryptoExchangeRulesEnabled: false",
    ],
    description:
      "Detects hardcoded Coinbase API keys, CDP key paths (organizations/uuid/apiKeys/uuid), EC private keys, and secrets (`COINBASE_API_KEY`, `COINBASE_API_SECRET`, `CB_ACCESS_KEY`), elevating paired keys+secrets to CRITICAL.",
  },
  {
    id: "SEC_EXCHANGE_KRAKEN_CREDENTIALS",
    name: "Exposed Kraken API Key or Private Secret",
    family: "cryptoExchanges",
    cwe: "CWE-798",
    defaultSeverity: "CRITICAL",
    languages: ["dotenv", "python", "javascript", "typescript", "yaml", "json"],
    disableKeys: [
      'disabledRules: ["SEC_EXCHANGE_KRAKEN_CREDENTIALS"]',
      "rules.cryptoExchanges: false",
      "cryptoExchangeRulesEnabled: false",
    ],
    description:
      "Detects hardcoded Kraken API keys and base64 private keys (`KRAKEN_API_KEY`, `KRAKEN_API_SECRET`, `KRAKEN_PRIVATE_KEY`), elevating paired keys+secrets to CRITICAL and reporting key-only matches at lower severity.",
  },
  // ── Credential File Structure Rules (`src/lib/rules/credential-file-rules.ts`) ─
  {
    id: "SEC_APPLE_P8_PRIVATE_KEY",
    name: "Exposed Apple APNs / App Store Connect .p8 Private Key",
    family: "credentialFiles",
    cwe: "CWE-798",
    defaultSeverity: "CRITICAL",
    languages: ["pkcs8 (.p8)"],
    disableKeys: [
      'disabledRules: ["SEC_APPLE_P8_PRIVATE_KEY"]',
      "rules.credentialFiles: false",
      "credentialFileRulesEnabled: false",
    ],
    description:
      "Detects Apple `.p8` PKCS#8 private keys for APNs and App Store Connect (`CRITICAL`) with file kind and revocation page.",
  },
  {
    id: "SEC_GOOGLE_OAUTH_CLIENT_SECRET_FILE",
    name: "Exposed Google OAuth Client Secret JSON File",
    family: "credentialFiles",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["json"],
    disableKeys: [
      'disabledRules: ["SEC_GOOGLE_OAUTH_CLIENT_SECRET_FILE"]',
      "rules.credentialFiles: false",
      "credentialFileRulesEnabled: false",
    ],
    description:
      "Detects Google OAuth 2.0 `installed`/`web` client secret JSON structures regardless of filename while masking `client_secret` values.",
  },
  {
    id: "SEC_FIREBASE_ADMIN_SERVICE_ACCOUNT",
    name: "Exposed Firebase Admin SDK / GCP Service Account JSON File",
    family: "credentialFiles",
    cwe: "CWE-798",
    defaultSeverity: "CRITICAL",
    languages: ["json"],
    disableKeys: [
      'disabledRules: ["SEC_FIREBASE_ADMIN_SERVICE_ACCOUNT"]',
      "rules.credentialFiles: false",
      "credentialFileRulesEnabled: false",
    ],
    description:
      "Detects Firebase Admin SDK and GCP service account JSON files by structure (`CRITICAL`) while ignoring public Firebase client configs.",
  },
  // ── Social & Gaming Platform App Secret Rules (`src/lib/rules/social-gaming-secrets-rules.ts`) ─
  {
    id: "SEC_SOCIAL_FACEBOOK_APP_SECRET",
    name: "Exposed Facebook App Secret",
    family: "socialGaming",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["dotenv", "typescript", "javascript", "python"],
    disableKeys: [
      'disabledRules: ["SEC_SOCIAL_FACEBOOK_APP_SECRET"]',
      "rules.socialGaming: false",
      "socialGamingRulesEnabled: false",
    ],
    description: "Detects hardcoded Facebook App Secrets while skipping public App IDs.",
  },
  {
    id: "SEC_SOCIAL_X_API_CREDENTIALS",
    name: "Exposed X (Twitter) API Secret or Bearer Token",
    family: "socialGaming",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["dotenv", "typescript", "javascript", "python"],
    disableKeys: [
      'disabledRules: ["SEC_SOCIAL_X_API_CREDENTIALS"]',
      "rules.socialGaming: false",
      "socialGamingRulesEnabled: false",
    ],
    description:
      "Detects X (Twitter) Consumer/API secrets and Bearer tokens while skipping public Client IDs.",
  },
  {
    id: "SEC_SOCIAL_LINKEDIN_CLIENT_SECRET",
    name: "Exposed LinkedIn OAuth Client Secret",
    family: "socialGaming",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["dotenv", "typescript", "javascript", "python"],
    disableKeys: [
      'disabledRules: ["SEC_SOCIAL_LINKEDIN_CLIENT_SECRET"]',
      "rules.socialGaming: false",
      "socialGamingRulesEnabled: false",
    ],
    description: "Detects LinkedIn OAuth Client Secrets while ignoring public Client IDs.",
  },
  {
    id: "SEC_GAMING_TWITCH_CLIENT_SECRET",
    name: "Exposed Twitch OAuth Client Secret",
    family: "socialGaming",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["dotenv", "typescript", "javascript", "python"],
    disableKeys: [
      'disabledRules: ["SEC_GAMING_TWITCH_CLIENT_SECRET"]',
      "rules.socialGaming: false",
      "socialGamingRulesEnabled: false",
    ],
    description:
      "Detects Twitch Client Secrets and OAuth chat tokens while ignoring public Client IDs.",
  },
  {
    id: "SEC_GAMING_STEAM_API_KEY",
    name: "Exposed Steam Web API Key",
    family: "socialGaming",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["dotenv", "typescript", "javascript", "python"],
    disableKeys: [
      'disabledRules: ["SEC_GAMING_STEAM_API_KEY"]',
      "rules.socialGaming: false",
      "socialGamingRulesEnabled: false",
    ],
    description:
      "Detects Steam Web API keys via variable and API endpoint context while ignoring public App/Steam IDs.",
  },
  {
    id: "SEC_SOCIAL_DISCORD_CLIENT_SECRET",
    name: "Exposed Discord OAuth Client Secret",
    family: "socialGaming",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["dotenv", "typescript", "javascript", "python"],
    disableKeys: [
      'disabledRules: ["SEC_SOCIAL_DISCORD_CLIENT_SECRET"]',
      "rules.socialGaming: false",
      "socialGamingRulesEnabled: false",
    ],
    description:
      "Detects Discord OAuth Client Secrets while skipping public Client/Application IDs.",
  },
  // ── Application Framework Session Secrets (`src/lib/rules/framework-secrets-rules.ts`) ─
  {
    id: "SEC_FRAMEWORK_DJANGO_SECRET_KEY",
    name: "Hardcoded Django SECRET_KEY",
    family: "frameworkSecrets",
    cwe: "CWE-798",
    defaultSeverity: "CRITICAL",
    languages: ["python", "dotenv"],
    disableKeys: [
      'disabledRules: ["SEC_FRAMEWORK_DJANGO_SECRET_KEY"]',
      "rules.frameworkSecrets: false",
      "frameworkSecretRulesEnabled: false",
    ],
    description:
      "Detects hardcoded Django `SECRET_KEY` values while ignoring environment lookups and placeholders, with rotation impact notes.",
  },
  {
    id: "SEC_FRAMEWORK_RAILS_SECRET",
    name: "Exposed Ruby on Rails master.key or secret_key_base",
    family: "frameworkSecrets",
    cwe: "CWE-798",
    defaultSeverity: "CRITICAL",
    languages: ["ruby", "yaml", "rails master.key"],
    disableKeys: [
      'disabledRules: ["SEC_FRAMEWORK_RAILS_SECRET"]',
      "rules.frameworkSecrets: false",
      "frameworkSecretRulesEnabled: false",
    ],
    description:
      "Detects committed Rails `master.key`, `credentials/*.key`, and hardcoded `secret_key_base` values while ignoring ERB env lookups.",
  },
  {
    id: "SEC_FRAMEWORK_LARAVEL_APP_KEY",
    name: "Hardcoded Laravel APP_KEY",
    family: "frameworkSecrets",
    cwe: "CWE-798",
    defaultSeverity: "CRITICAL",
    languages: ["php", "dotenv"],
    disableKeys: [
      'disabledRules: ["SEC_FRAMEWORK_LARAVEL_APP_KEY"]',
      "rules.frameworkSecrets: false",
      "frameworkSecretRulesEnabled: false",
    ],
    description:
      "Detects hardcoded Laravel `APP_KEY` values while ignoring `env('APP_KEY')` and placeholders, explaining session/encryption rotation impact.",
  },
  {
    id: "SEC_FRAMEWORK_WORDPRESS_SALTS",
    name: "Hardcoded WordPress wp-config.php Auth Keys & Salts",
    family: "frameworkSecrets",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["php", "dotenv"],
    disableKeys: [
      'disabledRules: ["SEC_FRAMEWORK_WORDPRESS_SALTS"]',
      "rules.frameworkSecrets: false",
      "frameworkSecretRulesEnabled: false",
    ],
    description:
      "Detects hardcoded WordPress auth keys and salts while skipping `'put your unique phrase here'` and env lookups.",
  },
  // ── Framework Configuration Credential Rules (`src/lib/rules/framework-config-rules.ts`) ─
  {
    id: "SEC_FW_CONFIG_WEB_CONFIG",
    name: "Hardcoded Credentials or Machine Key in ASP.NET web.config",
    family: "frameworkConfig",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["xml (web.config)"],
    disableKeys: [
      'disabledRules: ["SEC_FW_CONFIG_WEB_CONFIG"]',
      "rules.frameworkConfig: false",
      "frameworkConfigRulesEnabled: false",
    ],
    description:
      "Detects literal connection string passwords, static `machineKey` keys, and secret `appSettings` in `web.config` while ignoring `AutoGenerate` and placeholders.",
  },
  {
    id: "SEC_FW_CONFIG_APPSETTINGS",
    name: "Hardcoded Connection Strings or Secrets in appsettings.json",
    family: "frameworkConfig",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["json (appsettings.json)"],
    disableKeys: [
      'disabledRules: ["SEC_FW_CONFIG_APPSETTINGS"]',
      "rules.frameworkConfig: false",
      "frameworkConfigRulesEnabled: false",
    ],
    description:
      "Detects literal passwords and signing secrets in `appsettings.json` property paths while ignoring environment placeholders and integrated auth.",
  },
  {
    id: "SEC_FW_CONFIG_SPRING_PROPERTIES",
    name: "Hardcoded Credentials in Spring application.properties or application.yml",
    family: "frameworkConfig",
    cwe: "CWE-798",
    defaultSeverity: "HIGH",
    languages: ["properties", "yaml"],
    disableKeys: [
      'disabledRules: ["SEC_FW_CONFIG_SPRING_PROPERTIES"]',
      "rules.frameworkConfig: false",
      "frameworkConfigRulesEnabled: false",
    ],
    description:
      "Detects literal datasource passwords and secrets across `application.properties` and `application*.yml` while ignoring `${...}` placeholders.",
  },
  // ── User Dump Password Hash Rules (`src/lib/rules/user-dump-rules.ts`) ─────
  {
    id: "SEC_DUMP_SQL_PASSWORD_HASHES",
    name: "SQL User Table INSERT Dump Containing Password Hashes",
    family: "userDumps",
    cwe: "CWE-312",
    defaultSeverity: "HIGH",
    languages: ["sql", "text"],
    disableKeys: [
      'disabledRules: ["SEC_DUMP_SQL_PASSWORD_HASHES"]',
      "rules.userDumps: false",
      "userDumpRulesEnabled: false",
    ],
    description:
      "Detects SQL INSERT dumps containing user emails and bcrypt/argon2/scrypt/PBKDF2 password hashes regardless of filename, reporting counts and masked samples without exposing raw values.",
  },
  {
    id: "SEC_DUMP_CSV_PASSWORD_HASHES",
    name: "CSV User Export Containing Password Hashes",
    family: "userDumps",
    cwe: "CWE-312",
    defaultSeverity: "HIGH",
    languages: ["csv", "text"],
    disableKeys: [
      'disabledRules: ["SEC_DUMP_CSV_PASSWORD_HASHES"]',
      "rules.userDumps: false",
      "userDumpRulesEnabled: false",
    ],
    description:
      "Detects CSV headers with email and password_hash columns alongside hashed rows regardless of filename, reporting counts and masked samples without exposing raw values.",
  },
  // ── Mail Archive Rules (`src/lib/rules/mail-archive-rules.ts`) ──────────────
  {
    id: "SEC_MAIL_ARCHIVE_ARTIFACT",
    name: "Committed Mail Archive Artifact (PST, MBOX, EML)",
    family: "mailArchives",
    cwe: "CWE-200",
    defaultSeverity: "MEDIUM",
    languages: ["pst", "mbox", "eml"],
    disableKeys: [
      'disabledRules: ["SEC_MAIL_ARCHIVE_ARTIFACT"]',
      "rules.mailArchives: false",
      "mailArchiveRulesEnabled: false",
    ],
    description:
      "Flags committed PST (`!BDN`), MBOX, and EML mail archives detected by binary signature or RFC 5322 header structure as sensitive artifacts even when no secret is embedded.",
  },
  {
    id: "SEC_MAIL_ARCHIVE_SECRET",
    name: "Secret or Password Reset Token Inside Mail Archive",
    family: "mailArchives",
    cwe: "CWE-312",
    defaultSeverity: "HIGH",
    languages: ["mbox", "eml"],
    disableKeys: [
      'disabledRules: ["SEC_MAIL_ARCHIVE_SECRET"]',
      "rules.mailArchives: false",
      "mailArchiveRulesEnabled: false",
    ],
    description:
      "Decodes EML and MBOX MIME text bodies within a size cap, runs secret and password-reset URL token detectors, and reports findings with the message index and masked values.",
  },
  // ── Password Manager Export Rules (`src/lib/rules/password-manager-rules.ts`) ─
  {
    id: "SEC_KEEPASS_DATABASE_EXPORT",
    name: "Committed KeePass Database or XML Vault Export",
    family: "passwordManagers",
    cwe: "CWE-312",
    defaultSeverity: "CRITICAL",
    languages: ["kdbx", "kdb", "xml"],
    disableKeys: [
      'disabledRules: ["SEC_KEEPASS_DATABASE_EXPORT"]',
      "rules.passwordManagers: false",
      "passwordManagerRulesEnabled: false",
    ],
    description:
      "Detects KeePass .kdbx/.kdb databases by magic bytes and non-empty XML exports regardless of filename, requiring rotation of every stored credential.",
  },
  {
    id: "SEC_BITWARDEN_VAULT_EXPORT",
    name: "Committed Bitwarden JSON or CSV Vault Export",
    family: "passwordManagers",
    cwe: "CWE-312",
    defaultSeverity: "CRITICAL",
    languages: ["json", "csv"],
    disableKeys: [
      'disabledRules: ["SEC_BITWARDEN_VAULT_EXPORT"]',
      "rules.passwordManagers: false",
      "passwordManagerRulesEnabled: false",
    ],
    description:
      "Detects encrypted or unencrypted Bitwarden JSON and CSV vault exports by content structure regardless of filename, ignoring empty exports and allowlisted sample files.",
  },
  {
    id: "SEC_ONEPASSWORD_VAULT_EXPORT",
    name: "Committed 1Password 1PUX or CSV Vault Export",
    family: "passwordManagers",
    cwe: "CWE-312",
    defaultSeverity: "CRITICAL",
    languages: ["1pux", "json", "csv"],
    disableKeys: [
      'disabledRules: ["SEC_ONEPASSWORD_VAULT_EXPORT"]',
      "rules.passwordManagers: false",
      "passwordManagerRulesEnabled: false",
    ],
    description:
      "Detects 1Password .1pux archives, export.data JSON, and CSV exports by content structure regardless of filename, ignoring empty exports and allowlisted sample files.",
  },
  // ── Docker Auth Config Rules (`src/lib/rules/docker-auth-rules.ts`) ─────────
  {
    id: "SEC_DOCKER_REGISTRY_AUTH_CONFIG",
    name: "Docker / Kubernetes Registry Auth Config With Embedded Credentials",
    family: "dockerAuth",
    cwe: "CWE-522",
    defaultSeverity: "CRITICAL",
    languages: ["json", "yaml"],
    disableKeys: [
      'disabledRules: ["SEC_DOCKER_REGISTRY_AUTH_CONFIG"]',
      "rules.dockerAuth: false",
      "dockerAuthRulesEnabled: false",
    ],
        description:
      "Parses Docker config.json and Kubernetes .dockerconfigjson auths entries, decodes base64 credentials, reports the registry host with masked credentials, and ignores helper-only (credsStore/credHelpers) files.",
  },
  // ── XML External Entity (XXE) Rules (`src/lib/rules/xxe-rules.ts`) ──────────
  {
    id: "SEC_XXE_NODE_XML_ENTITY",
    name: "Node.js Unsafe XML Parser External Entity Processing (XXE)",
    family: "patterns",
    cwe: "CWE-611",
    defaultSeverity: "HIGH",
    languages: ["javascript", "typescript"],
    disableKeys: [
      'disabledRules: ["SEC_XXE_NODE_XML_ENTITY"]',
      "rules.patterns: false",
      "patternRulesEnabled: false",
    ],
    description:
      "Flags libxmljs (noent: true / dtdload: true), fast-xml-parser, and xml2js XML parsers configured with entity expansion on user input (CWE-611).",
  },
  {
    id: "SEC_XXE_PYTHON_XML_ENTITY",
    name: "Python Unsafe XML Parser External Entity Resolution (XXE)",
    family: "patterns",
    cwe: "CWE-611",
    defaultSeverity: "HIGH",
    languages: ["python"],
    disableKeys: [
      'disabledRules: ["SEC_XXE_PYTHON_XML_ENTITY"]',
      "rules.patterns: false",
      "patternRulesEnabled: false",
    ],
    description:
      "Flags lxml.etree.XMLParser(resolve_entities=True / load_dtd=True) and xml.sax/minidom usage on untrusted input without defusedxml (CWE-611).",
  },
  {
    id: "SEC_XXE_PHP_LIBXML_ENTITY",
    name: "PHP Unsafe libxml External Entity Loading (XXE)",
    family: "patterns",
    cwe: "CWE-611",
    defaultSeverity: "HIGH",
    languages: ["php"],
    disableKeys: [
      'disabledRules: ["SEC_XXE_PHP_LIBXML_ENTITY"]',
      "rules.patterns: false",
      "patternRulesEnabled: false",
    ],
    description:
      "Flags libxml_disable_entity_loader(false) and LIBXML_NOENT / LIBXML_DTDLOAD parser options in PHP (CWE-611).",
  },
  // ── Server-Side Template Injection Rules (`src/lib/rules/ssti-rules.ts`) ────
  {
    id: "SEC_SSTI_PYTHON_TEMPLATE_INJECTION",
    name: "Python Server-Side Template Injection (Jinja2 / Flask / Mako)",
    family: "patterns",
    cwe: "CWE-1336",
    defaultSeverity: "HIGH",
    languages: ["python"],
    disableKeys: [
      'disabledRules: ["SEC_SSTI_PYTHON_TEMPLATE_INJECTION"]',
      "rules.patterns: false",
      "patternRulesEnabled: false",
    ],
    description:
      "Detects render_template_string, jinja2.Template, Mako Template, and Environment().from_string rendered with request-derived or concatenated template strings instead of static templates + context variables (CWE-1336).",
  },
  {
    id: "SEC_SSTI_NODE_TEMPLATE_INJECTION",
    name: "Node.js Server-Side Template Injection (EJS / Pug / Handlebars / Eval Helpers)",
    family: "patterns",
    cwe: "CWE-1336",
    defaultSeverity: "HIGH",
    languages: ["javascript", "typescript"],
    disableKeys: [
      'disabledRules: ["SEC_SSTI_NODE_TEMPLATE_INJECTION"]',
      "rules.patterns: false",
      "patternRulesEnabled: false",
    ],
    description:
      "Detects ejs.render, pug.render, handlebars.compile, and eval-style template helpers called with request-derived or interpolated template source strings (CWE-1336).",
  },
  // ── Mass Assignment Rules (`src/lib/rules/mass-assignment-rules.ts`) ─────────
  {
    id: "SEC_MASS_ASSIGNMENT_NODE",
    name: "Unfiltered Request Body in Node.js ORM Write (Mass Assignment)",
    family: "massAssignment",
    cwe: "CWE-915",
    defaultSeverity: "HIGH",
    languages: ["javascript", "typescript"],
    disableKeys: [
      'disabledRules: ["SEC_MASS_ASSIGNMENT_NODE"]',
      "rules.massAssignment: false",
      "massAssignmentRulesEnabled: false",
    ],
    description:
      "Flags Prisma, Sequelize, and Mongoose create/update/findOneAndUpdate calls receiving unfiltered req.body or request.json() directly or via spread, while suppressing schema-parsed or pick()-filtered payloads (CWE-915).",
  },
  {
    id: "SEC_MASS_ASSIGNMENT_PYTHON",
    name: "Unfiltered Request Data in Python ORM Write (Mass Assignment)",
    family: "massAssignment",
    cwe: "CWE-915",
    defaultSeverity: "HIGH",
    languages: ["python"],
    disableKeys: [
      'disabledRules: ["SEC_MASS_ASSIGNMENT_PYTHON"]',
      "rules.massAssignment: false",
      "massAssignmentRulesEnabled: false",
    ],
    description:
      "Flags Django Model.objects.create(**request.data) and Python Model(**request.json()) calls unpacking unfiltered request data, while suppressing explicit serializer/schema allowlists (CWE-915).",
  },
  // ── Unauthenticated Mutating Route Rules (`src/lib/rules/missing-auth-route-rules.ts`) ──
  {
    id: "SEC_ROUTE_MISSING_AUTH_NODE",
    name: "Unauthenticated Mutating Node.js Route (Express / Fastify / Next.js)",
    family: "missingAuthRoute",
    cwe: "CWE-862",
    defaultSeverity: "MEDIUM",
    languages: ["javascript", "typescript"],
    disableKeys: [
      'disabledRules: ["SEC_ROUTE_MISSING_AUTH_NODE"]',
      "rules.missingAuthRoute: false",
      "missingAuthRouteRulesEnabled: false",
    ],
    description:
      "Flags newly added POST, PUT, PATCH, and DELETE Express, Fastify, and Next.js Route Handlers without recognizable auth middleware, custom .secureflow.json authHelpers, or @public allowlist comments (CWE-862).",
  },
  {
    id: "SEC_ROUTE_MISSING_AUTH_PYTHON",
    name: "Unauthenticated Mutating Python Route (Flask / FastAPI)",
    family: "missingAuthRoute",
    cwe: "CWE-862",
    defaultSeverity: "MEDIUM",
    languages: ["python"],
    disableKeys: [
      'disabledRules: ["SEC_ROUTE_MISSING_AUTH_PYTHON"]',
      "rules.missingAuthRoute: false",
      "missingAuthRouteRulesEnabled: false",
    ],
    description:
      "Flags newly added POST, PUT, PATCH, and DELETE Flask and FastAPI routes without recognizable decorators (@login_required), Depends(get_current_user) auth dependencies, custom .secureflow.json authHelpers, or @public comments (CWE-862).",
  },
  // ── Arbitrary File Upload Rules (`src/lib/rules/file-upload-rules.ts`) ─────
  {
    id: "SEC_UPLOAD_NODE_MISSING_LIMITS_FILTER",
    name: "Node.js File Upload Missing Limits, Filter, or Using Client Filename",
    family: "patterns",
    cwe: "CWE-434",
    defaultSeverity: "HIGH",
    languages: ["javascript", "typescript"],
    disableKeys: [
      'disabledRules: ["SEC_UPLOAD_NODE_MISSING_LIMITS_FILTER"]',
      "rules.patterns: false",
      "patternRulesEnabled: false",
    ],
    description:
      "Detects Multer, formidable, and busboy configurations missing size limits or file filters, and storage paths built with client-supplied originalname/filename (CWE-434).",
  },
  {
    id: "SEC_UPLOAD_PYTHON_UNVALIDATED_FILENAME",
    name: "Python File Upload Saved Without Sanitization or Validators",
    family: "patterns",
    cwe: "CWE-434",
    defaultSeverity: "HIGH",
    languages: ["python"],
    disableKeys: [
      'disabledRules: ["SEC_UPLOAD_PYTHON_UNVALIDATED_FILENAME"]',
      "rules.patterns: false",
      "patternRulesEnabled: false",
    ],
    description:
      "Detects Flask and Django file uploads saved without secure_filename / random server naming and size, MIME, or magic-byte validation (CWE-434).",
  },
  // ── WebSocket Origin & Auth Rules (`src/lib/rules/websocket-security-rules.ts`) ──
  {
    id: "SEC_WS_NODE_NO_ORIGIN_OR_AUTH",
    name: "Node.js WebSocket Server Missing Origin Allowlist or Connect Authentication",
    family: "websocket",
    cwe: "CWE-1385",
    defaultSeverity: "HIGH",
    languages: ["javascript", "typescript"],
    disableKeys: [
      'disabledRules: ["SEC_WS_NODE_NO_ORIGIN_OR_AUTH"]',
      "rules.websocket: false",
      "websocketRulesEnabled: false",
    ],
    description:
      "Flags ws, socket.io, and uWebSockets.js WebSocket servers missing Origin/CORS restriction or upgrade/middleware token authentication (CWE-1385).",
  },
  {
    id: "SEC_WS_PYTHON_NO_ORIGIN_OR_AUTH",
    name: "Python WebSocket Route Missing Origin Validation or Connect Authentication",
    family: "websocket",
    cwe: "CWE-1385",
    defaultSeverity: "HIGH",
    languages: ["python"],
    disableKeys: [
      'disabledRules: ["SEC_WS_PYTHON_NO_ORIGIN_OR_AUTH"]',
      "rules.websocket: false",
      "websocketRulesEnabled: false",
    ],
    description:
      "Flags FastAPI WebSocket routes and Django Channels consumers accepting connections without validating Origin headers and session/token authentication (CWE-1385).",
  },
  // ── Android Manifest Rules (`src/lib/rules/android-manifest-rules.ts`) ─────
  {
    id: "SEC_ANDROID_MANIFEST_DEBUGGABLE",
    name: "AndroidManifest Debuggable Application Enabled",
    family: "androidManifest",
    cwe: "CWE-489",
    defaultSeverity: "HIGH",
    languages: ["AndroidManifest.xml"],
    disableKeys: [
      'disabledRules: ["SEC_ANDROID_MANIFEST_DEBUGGABLE"]',
      "rules.androidManifest: false",
      "androidManifestRulesEnabled: false",
    ],
    description:
      'Flags android:debuggable="true" on <application> elements in AndroidManifest.xml (downgraded to LOW on debug/test build variants).',
  },
  {
    id: "SEC_ANDROID_MANIFEST_ALLOW_BACKUP",
    name: "AndroidManifest AllowBackup Enabled Without Backup Rules",
    family: "androidManifest",
    cwe: "CWE-926",
    defaultSeverity: "MEDIUM",
    languages: ["AndroidManifest.xml"],
    disableKeys: [
      'disabledRules: ["SEC_ANDROID_MANIFEST_ALLOW_BACKUP"]',
      "rules.androidManifest: false",
      "androidManifestRulesEnabled: false",
    ],
    description:
      'Flags android:allowBackup="true" on <application> when neither android:fullBackupContent nor android:dataExtractionRules is configured.',
  },
  {
    id: "SEC_ANDROID_MANIFEST_CLEARTEXT_TRAFFIC",
    name: "AndroidManifest Cleartext Traffic Enabled",
    family: "androidManifest",
    cwe: "CWE-319",
    defaultSeverity: "HIGH",
    languages: ["AndroidManifest.xml"],
    disableKeys: [
      'disabledRules: ["SEC_ANDROID_MANIFEST_CLEARTEXT_TRAFFIC"]',
      "rules.androidManifest: false",
      "androidManifestRulesEnabled: false",
    ],
    description:
      'Flags android:usesCleartextTraffic="true" on <application> in AndroidManifest.xml (downgraded to LOW on debug/test build variants).',
  },
  {
    id: "SEC_ANDROID_MANIFEST_EXPORTED_COMPONENT",
    name: "Exported Android Component Without Permission or Intent-Filter Justification",
    family: "androidManifest",
    cwe: "CWE-926",
    defaultSeverity: "HIGH",
    languages: ["AndroidManifest.xml"],
    disableKeys: [
      'disabledRules: ["SEC_ANDROID_MANIFEST_EXPORTED_COMPONENT"]',
      "rules.androidManifest: false",
      "androidManifestRulesEnabled: false",
    ],
    description:
      'Flags exported <activity>, <activity-alias>, <service>, or <receiver> elements (android:exported="true") lacking an android:permission guard or valid <intent-filter> justification.',
  },
  // ── Dependency Confusion & Registry Rules (`src/lib/rules/dependency-confusion-rules.ts`) ──
  {
    id: "SEC_DEP_PIP_EXTRA_INDEX_URL",
    name: "Pip Secondary Package Index (--extra-index-url)",
    family: "dependencyConfusion",
    cwe: "CWE-427",
    defaultSeverity: "HIGH",
    languages: ["pip.conf", "requirements.txt", "pyproject.toml", "Dockerfile"],
    disableKeys: [
      'disabledRules: ["SEC_DEP_PIP_EXTRA_INDEX_URL"]',
      "rules.dependencyConfusion: false",
      "dependencyConfusionRulesEnabled: false",
    ],
    description:
      "Detects --extra-index-url, extra-index-url, and PIP_EXTRA_INDEX_URL settings across pip.conf, requirements*.txt, pyproject.toml, and Dockerfiles while allowing single --index-url configs, and recommends a single trusted virtual index with lockfile hash checks.",
  },
  {
    id: "SEC_DEP_NPM_SCOPED_NO_REGISTRY_MAPPING",
    name: "Scoped npm Package Missing Registry Mapping",
    family: "dependencyConfusion",
    cwe: "CWE-427",
    defaultSeverity: "HIGH",
    languages: [".npmrc", "package.json", "Dockerfile"],
    disableKeys: [
      'disabledRules: ["SEC_DEP_NPM_SCOPED_NO_REGISTRY_MAPPING"]',
      "rules.dependencyConfusion: false",
      "dependencyConfusionRulesEnabled: false",
    ],
    description:
      "Detects scoped npm packages referenced without an explicit @scope:registry= mapping in .npmrc or CLI flags, preventing public registry fallback.",
  },
  {
    id: "SEC_DEP_UNSCOPED_PRIVATE_REGISTRY",
    name: "Unscoped Internal Package Alongside Private Registry",
    family: "dependencyConfusion",
    cwe: "CWE-427",
    defaultSeverity: "HIGH",
    languages: [".npmrc", "package.json", "Dockerfile"],
    disableKeys: [
      'disabledRules: ["SEC_DEP_UNSCOPED_PRIVATE_REGISTRY"]',
      "rules.dependencyConfusion: false",
      "dependencyConfusionRulesEnabled: false",
    ],
    description:
      "Detects unscoped internal package names paired with private registry configurations where public registry packages could take precedence unless scoped or pinned with lockfile integrity checks.",
  },
];

export const RULE_REGISTRY_BY_ID: ReadonlyMap<string, RuleRegistryEntry> = new Map(
  DETERMINISTIC_RULE_REGISTRY.map((entry) => [entry.id, entry]),
);

const VALID_RULE_SEVERITIES = new Set<RuleSeverity>(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]);

/**
 * Validates that every registered rule carries complete, non-empty metadata.
 */
export function validateRuleRegistry(
  entries: readonly RuleRegistryEntry[] = DETERMINISTIC_RULE_REGISTRY,
): { valid: boolean; errors: string[] } {
  const errors: string[] = [];
  const seenIds = new Set<string>();

  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i]!;
    const label = entry.id || `index[${i}]`;

    if (!entry.id || !entry.id.trim()) {
      errors.push(`Rule at index ${i} is missing required 'id'.`);
    } else if (seenIds.has(entry.id)) {
      errors.push(`Duplicate rule id registered: '${entry.id}'.`);
    } else {
      seenIds.add(entry.id);
    }

    if (!entry.name || !entry.name.trim()) {
      errors.push(`Rule '${label}' is missing required 'name'.`);
    }
    if (!entry.family || !entry.family.trim()) {
      errors.push(`Rule '${label}' is missing required 'family'.`);
    }
    if (!entry.cwe || (entry.cwe !== NO_CWE_VALUE && !/^CWE-\d+$/.test(entry.cwe))) {
      errors.push(
        `Rule '${label}' has invalid 'cwe' (${String(entry.cwe)}); expected 'CWE-<id>' or '${NO_CWE_VALUE}'.`,
      );
    }
    if (!VALID_RULE_SEVERITIES.has(entry.defaultSeverity)) {
      errors.push(
        `Rule '${label}' has invalid defaultSeverity '${String(entry.defaultSeverity)}'.`,
      );
    }
    if (!Array.isArray(entry.languages) || entry.languages.length === 0) {
      errors.push(`Rule '${label}' must list at least one supported language or framework.`);
    } else if (entry.languages.some((lang) => typeof lang !== "string" || !lang.trim())) {
      errors.push(`Rule '${label}' contains an empty entry in 'languages'.`);
    }
    if (!Array.isArray(entry.disableKeys) || entry.disableKeys.length === 0) {
      errors.push(`Rule '${label}' must list at least one supported disable key.`);
    } else if (entry.disableKeys.some((k) => typeof k !== "string" || !k.trim())) {
      errors.push(`Rule '${label}' contains an empty entry in 'disableKeys'.`);
    }
    if (!entry.description || !entry.description.trim()) {
      errors.push(`Rule '${label}' is missing required 'description'.`);
    }
  }

  return {
    valid: errors.length === 0,
    errors,
  };
}

/**
 * Returns a deterministic snapshot of all registered rules sorted by family and rule ID.
 */
export function getRegisteredRules(): RuleRegistryEntry[] {
  return [...DETERMINISTIC_RULE_REGISTRY].sort((a, b) => a.id.localeCompare(b.id));
}

/**
 * Builds the stable, documented JSON payload emitted by `secureflow rules list --json`.
 */
export function buildRulesListJsonPayload(
  rules: readonly RuleRegistryEntry[] = getRegisteredRules(),
): RulesListJsonPayload {
  return {
    schemaVersion: RULES_LIST_SCHEMA_VERSION,
    totalRules: rules.length,
    configExamples: {
      disableRuleById: {
        rules: {
          disabledRules: [rules[0]?.id ?? "SEC_PY_TLS_VERIFY_DISABLED"],
        },
      },
      disableRuleFamily: {
        rules: {
          patterns: false,
        },
      },
    },
    rules: rules.map((r) => ({
      id: r.id,
      name: r.name,
      family: r.family,
      cwe: r.cwe || NO_CWE_VALUE,
      defaultSeverity: r.defaultSeverity,
      languages: [...r.languages],
      disableKeys: [...r.disableKeys],
      description: r.description,
    })),
  };
}
