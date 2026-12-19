import { gzipSync } from "node:zlib";
import Ajv, { type ErrorObject } from "ajv";
import addFormats from "ajv-formats";

export const SARIF_2_1_0_MAX_RESULTS_PER_RUN = 5_000;
export const GITHUB_SARIF_MAX_GZIP_BYTES = 10 * 1024 * 1024; // 10 MiB compressed limit
export const GITHUB_SARIF_MAX_JSON_BYTES = 50 * 1024 * 1024; // 50 MiB uncompressed limit

/**
 * OASIS SARIF v2.1.0 JSON Schema subset covering every structural construct produced
 * by SecureFlow and enforced by GitHub Code Scanning (#2924).
 */
export const SARIF_2_1_0_JSON_SCHEMA = {
  $schema: "http://json-schema.org/draft-07/schema#",
  title: "SARIF 2.1.0 Log Schema",
  type: "object",
  required: ["version", "runs"],
  additionalProperties: true,
  properties: {
    $schema: { type: "string", format: "uri-reference", pattern: "sarif" },
    version: { const: "2.1.0" },
    runs: {
      type: "array",
      minItems: 1,
      items: { $ref: "#/definitions/run" },
    },
  },
  definitions: {
    multiformatMessageString: {
      type: "object",
      required: ["text"],
      additionalProperties: true,
      properties: {
        text: { type: "string", minLength: 1 },
        markdown: { type: "string" },
      },
    },
    artifactLocation: {
      type: "object",
      additionalProperties: true,
      properties: {
        uri: { type: "string", minLength: 1 },
        uriBaseId: { type: "string" },
        index: { type: "integer", minimum: 0 },
      },
    },
    region: {
      type: "object",
      additionalProperties: true,
      properties: {
        startLine: { type: "integer", minimum: 1 },
        startColumn: { type: "integer", minimum: 1 },
        endLine: { type: "integer", minimum: 1 },
        endColumn: { type: "integer", minimum: 1 },
        snippet: {
          type: "object",
          properties: {
            text: { type: "string" },
          },
        },
      },
    },
    physicalLocation: {
      type: "object",
      required: ["artifactLocation"],
      additionalProperties: true,
      properties: {
        artifactLocation: { $ref: "#/definitions/artifactLocation" },
        region: { $ref: "#/definitions/region" },
      },
    },
    location: {
      type: "object",
      required: ["physicalLocation"],
      additionalProperties: true,
      properties: {
        physicalLocation: { $ref: "#/definitions/physicalLocation" },
      },
    },
    reportingDescriptor: {
      type: "object",
      required: ["id"],
      additionalProperties: true,
      properties: {
        id: { type: "string", minLength: 1 },
        name: { type: "string", minLength: 1 },
        shortDescription: { $ref: "#/definitions/multiformatMessageString" },
        fullDescription: { $ref: "#/definitions/multiformatMessageString" },
        help: { $ref: "#/definitions/multiformatMessageString" },
        helpUri: { type: "string", format: "uri" },
        defaultConfiguration: {
          type: "object",
          additionalProperties: true,
          properties: {
            level: { enum: ["error", "warning", "note", "none"] },
          },
        },
        properties: {
          type: "object",
          additionalProperties: true,
          properties: {
            tags: { type: "array", items: { type: "string", minLength: 1 } },
            "security-severity": { type: "string", pattern: "^(10(\\.0+)?|[0-9](\\.[0-9]+)?)$" },
          },
        },
      },
    },
    notification: {
      type: "object",
      required: ["message"],
      additionalProperties: true,
      properties: {
        descriptor: {
          type: "object",
          properties: {
            id: { type: "string", minLength: 1 },
          },
        },
        level: { enum: ["error", "warning", "note", "none"] },
        message: { $ref: "#/definitions/multiformatMessageString" },
      },
    },
    invocation: {
      type: "object",
      required: ["executionSuccessful"],
      additionalProperties: true,
      properties: {
        executionSuccessful: { type: "boolean" },
        toolExecutionNotifications: {
          type: "array",
          items: { $ref: "#/definitions/notification" },
        },
      },
    },
    result: {
      type: "object",
      required: ["ruleId", "message", "locations"],
      additionalProperties: true,
      properties: {
        ruleId: { type: "string", minLength: 1 },
        ruleIndex: { type: "integer", minimum: 0 },
        level: { enum: ["error", "warning", "note", "none"] },
        message: { $ref: "#/definitions/multiformatMessageString" },
        locations: {
          type: "array",
          minItems: 1,
          items: { $ref: "#/definitions/location" },
        },
        partialFingerprints: {
          type: "object",
          additionalProperties: { type: "string", minLength: 1 },
        },
        baselineState: { enum: ["new", "existing", "absent", "updated"] },
      },
    },
    run: {
      type: "object",
      required: ["tool", "results"],
      additionalProperties: true,
      properties: {
        tool: {
          type: "object",
          required: ["driver"],
          additionalProperties: true,
          properties: {
            driver: {
              type: "object",
              required: ["name", "rules"],
              additionalProperties: true,
              properties: {
                name: { type: "string", minLength: 1 },
                version: { type: "string" },
                semanticVersion: { type: "string" },
                informationUri: { type: "string", format: "uri" },
                rules: {
                  type: "array",
                  items: { $ref: "#/definitions/reportingDescriptor" },
                },
              },
            },
          },
        },
        invocations: {
          type: "array",
          items: { $ref: "#/definitions/invocation" },
        },
        results: {
          type: "array",
          items: { $ref: "#/definitions/result" },
        },
      },
    },
  },
} as const;

let cachedValidator: ReturnType<Ajv["compile"]> | null = null;

function getSarifValidator() {
  if (!cachedValidator) {
    const ajv = new Ajv({ allErrors: true, strict: false });
    addFormats(ajv);
    cachedValidator = ajv.compile(SARIF_2_1_0_JSON_SCHEMA);
  }
  return cachedValidator;
}

export interface SarifSchemaValidationOptions {
  /** Maximum results permitted per run (default 5000). */
  maxResultsPerRun?: number;
  /** Maximum uncompressed JSON payload bytes (default 50 MiB). */
  maxJsonBytes?: number;
  /** Maximum gzipped payload bytes (default 10 MiB). */
  maxGzipBytes?: number;
  /** Require every rule descriptor to contain help text and CWE tag metadata (default true). */
  requireRuleMetadata?: boolean;
  /** Require relative POSIX artifact URIs and valid start/end lines (default true). */
  enforceGithubLocations?: boolean;
}

export interface SarifSchemaValidationResult {
  valid: boolean;
  errors: string[];
  metrics: {
    runCount: number;
    resultCount: number;
    ruleCount: number;
    jsonBytes: number;
    gzipBytes: number;
  };
}

function formatAjvErrors(errors: ErrorObject[] | null | undefined): string[] {
  if (!errors || errors.length === 0) return [];
  return errors.slice(0, 25).map((err) => {
    const where = err.instancePath || "(root)";
    return `${where}: ${err.message ?? "schema violation"}`;
  });
}

/**
 * Validates a SARIF 2.1.0 document using Ajv against the OASIS SARIF 2.1.0 schema plus
 * GitHub Code Scanning size, result-count, rule metadata, and location invariants (#2924).
 */
export function validateSarifAgainstOfficialSchema(
  doc: unknown,
  options: SarifSchemaValidationOptions = {},
): SarifSchemaValidationResult {
  const maxResultsPerRun = options.maxResultsPerRun ?? SARIF_2_1_0_MAX_RESULTS_PER_RUN;
  const maxJsonBytes = options.maxJsonBytes ?? GITHUB_SARIF_MAX_JSON_BYTES;
  const maxGzipBytes = options.maxGzipBytes ?? GITHUB_SARIF_MAX_GZIP_BYTES;
  const requireRuleMetadata = options.requireRuleMetadata ?? true;
  const enforceGithubLocations = options.enforceGithubLocations ?? true;

  const validate = getSarifValidator();
  const schemaOk = validate(doc);
  const errors = schemaOk ? [] : formatAjvErrors(validate.errors);

  if (!doc || typeof doc !== "object" || Array.isArray(doc)) {
    return {
      valid: false,
      errors: errors.length > 0 ? errors : ["SARIF document must be an object"],
      metrics: { runCount: 0, resultCount: 0, ruleCount: 0, jsonBytes: 0, gzipBytes: 0 },
    };
  }

  const jsonString = JSON.stringify(doc);
  const jsonBytes = Buffer.byteLength(jsonString, "utf8");
  const gzipBytes = gzipSync(Buffer.from(jsonString, "utf8")).length;

  if (jsonBytes > maxJsonBytes) {
    errors.push(`SARIF JSON size ${jsonBytes} bytes exceeds ${maxJsonBytes} byte limit`);
  }
  if (gzipBytes > maxGzipBytes) {
    errors.push(`SARIF gzip size ${gzipBytes} bytes exceeds ${maxGzipBytes} byte limit`);
  }

  const root = doc as {
    $schema?: unknown;
    runs?: Array<{
      tool?: {
        driver?: {
          rules?: Array<{
            id?: unknown;
            help?: { text?: unknown };
            helpUri?: unknown;
            properties?: { tags?: unknown[] };
          }>;
        };
      };
      results?: Array<{
        ruleId?: unknown;
        ruleIndex?: unknown;
        locations?: Array<{
          physicalLocation?: {
            artifactLocation?: { uri?: unknown };
            region?: { startLine?: unknown; endLine?: unknown };
          };
        }>;
      }>;
    }>;
  };

  if (typeof root.$schema !== "string" || !root.$schema.includes("sarif-2.1.0")) {
    errors.push("$schema must reference SARIF 2.1.0");
  }

  const runs = Array.isArray(root.runs) ? root.runs : [];
  let totalResults = 0;
  let totalRules = 0;

  runs.forEach((run, runIdx) => {
    const rules = Array.isArray(run?.tool?.driver?.rules) ? run.tool.driver.rules : [];
    const results = Array.isArray(run?.results) ? run.results : [];
    totalRules += rules.length;
    totalResults += results.length;

    if (results.length > maxResultsPerRun) {
      errors.push(
        `runs[${runIdx}].results length ${results.length} exceeds limit of ${maxResultsPerRun}`,
      );
    }

    if (requireRuleMetadata) {
      rules.forEach((rule, ruleIdx) => {
        if (typeof rule.id !== "string" || !rule.id.trim()) {
          errors.push(`runs[${runIdx}].tool.driver.rules[${ruleIdx}].id is required`);
        }
        const hasHelpText = typeof rule.help?.text === "string" && rule.help.text.trim().length > 0;
        const hasHelpUri = typeof rule.helpUri === "string" && rule.helpUri.trim().length > 0;
        if (!hasHelpText || !hasHelpUri) {
          errors.push(
            `runs[${runIdx}].tool.driver.rules[${ruleIdx}] must include both help.text and helpUri`,
          );
        }
        const tags = Array.isArray(rule.properties?.tags) ? rule.properties.tags : [];
        const hasCweTag = tags.some((t) => typeof t === "string" && /^CWE-\d+$/i.test(t.trim()));
        if (!hasCweTag) {
          errors.push(
            `runs[${runIdx}].tool.driver.rules[${ruleIdx}].properties.tags must include a CWE-* tag`,
          );
        }
      });
    }

    results.forEach((res, resIdx) => {
      if (typeof res.ruleIndex === "number") {
        if (res.ruleIndex < 0 || res.ruleIndex >= rules.length) {
          errors.push(`runs[${runIdx}].results[${resIdx}].ruleIndex out of bounds`);
        } else if (rules[res.ruleIndex]?.id !== res.ruleId) {
          errors.push(
            `runs[${runIdx}].results[${resIdx}].ruleIndex does not match ruleId '${String(res.ruleId)}'`,
          );
        }
      }

      if (enforceGithubLocations && Array.isArray(res.locations)) {
        res.locations.forEach((loc, locIdx) => {
          const uri = loc?.physicalLocation?.artifactLocation?.uri;
          if (typeof uri !== "string" || uri.length === 0) {
            errors.push(
              `runs[${runIdx}].results[${resIdx}].locations[${locIdx}] missing artifactLocation.uri`,
            );
          } else if (uri.includes("\\") || uri.startsWith("/") || uri.startsWith("./")) {
            errors.push(
              `runs[${runIdx}].results[${resIdx}].locations[${locIdx}].artifactLocation.uri '${uri}' must be repo-relative POSIX path`,
            );
          }

          const reg = loc?.physicalLocation?.region;
          if (reg) {
            if (typeof reg.startLine === "number" && reg.startLine < 1) {
              errors.push(
                `runs[${runIdx}].results[${resIdx}].locations[${locIdx}].region.startLine must be >= 1`,
              );
            }
            if (
              typeof reg.startLine === "number" &&
              typeof reg.endLine === "number" &&
              reg.endLine < reg.startLine
            ) {
              errors.push(
                `runs[${runIdx}].results[${resIdx}].locations[${locIdx}].region.endLine must be >= startLine`,
              );
            }
          }
        });
      }
    });
  });

  return {
    valid: errors.length === 0,
    errors,
    metrics: {
      runCount: runs.length,
      resultCount: totalResults,
      ruleCount: totalRules,
      jsonBytes,
      gzipBytes,
    },
  };
}
