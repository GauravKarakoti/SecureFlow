/**
 * Programmatic OpenAPI 3.1 spec generator & Zod schema-drift verifier (#2789).
 */
import type { z } from "zod";
import {
  badgeParamsSchema,
  bulkDismissBodySchema,
  findingSeveritySchema,
  findingTriageStatusSchema,
  findingsIssueBodySchema,
  findingsPatchBodySchema,
  localePreferenceBodySchema,
  policyEffectivenessQuerySchema,
  scansCompareQuerySchema,
} from "./schemas";
import {
  auditOpenApiRouteCoverage,
  type OpenApiRouteCoverageResult,
} from "./config-consistency-guard";

export interface JsonSchemaObject {
  type?: string;
  enum?: string[];
  properties?: Record<string, JsonSchemaObject>;
  required?: string[];
  items?: JsonSchemaObject;
  nullable?: boolean;
}

export interface OpenApiDriftIssue {
  schemaName: string;
  kind: "MISSING_IN_DOC" | "MISSING_PROPERTY" | "MISSING_REQUIRED_FIELD";
  detail: string;
}

function unwrapZodDef(schema: z.ZodTypeAny): {
  inner: z.ZodTypeAny;
  optional: boolean;
  nullable: boolean;
} {
  let current: z.ZodTypeAny = schema;
  let optional = false;
  let nullable = false;

  for (let depth = 0; depth < 8; depth++) {
    const def = (current as unknown as { _def?: Record<string, unknown> })._def;
    if (!def) break;
    const typeName = def.typeName as string | undefined;
    const typeTag = def.type as string | undefined;

    if (
      typeName === "ZodOptional" ||
      typeTag === "optional" ||
      typeName === "ZodDefault" ||
      typeTag === "default"
    ) {
      optional = true;
      current = (def.innerType as z.ZodTypeAny) ?? current;
      continue;
    }
    if (typeName === "ZodNullable" || typeTag === "nullable") {
      nullable = true;
      current = (def.innerType as z.ZodTypeAny) ?? current;
      continue;
    }
    if (typeName === "ZodEffects" && def.schema) {
      current = def.schema as z.ZodTypeAny;
      continue;
    }
    break;
  }

  return { inner: current, optional, nullable };
}

export function zodSchemaToJsonSchema(schema: z.ZodTypeAny): JsonSchemaObject {
  const { inner, nullable } = unwrapZodDef(schema);
  const def = (inner as unknown as { _def?: Record<string, unknown> })._def ?? {};
  const typeName = (def.typeName as string | undefined) ?? (def.type as string | undefined) ?? "";

  let out: JsonSchemaObject = { type: "string" };

  if (typeName === "ZodEnum" || typeName === "enum") {
    const values =
      (def.values as string[] | undefined) ??
      Object.values((def.entries as Record<string, string>) ?? {});
    out = { type: "string", enum: [...values] };
  } else if (typeName === "ZodNumber" || typeName === "number") {
    out = { type: "number" };
  } else if (typeName === "ZodBoolean" || typeName === "boolean") {
    out = { type: "boolean" };
  } else if (typeName === "ZodArray" || typeName === "array") {
    const itemType = (def.type as z.ZodTypeAny) ?? (def.element as z.ZodTypeAny);
    out = {
      type: "array",
      items: itemType ? zodSchemaToJsonSchema(itemType) : { type: "string" },
    };
  } else if (typeName === "ZodObject" || typeName === "object") {
    const rawShape =
      typeof def.shape === "function"
        ? (def.shape as () => Record<string, z.ZodTypeAny>)()
        : ((def.shape as Record<string, z.ZodTypeAny> | undefined) ?? {});
    const properties: Record<string, JsonSchemaObject> = {};
    const required: string[] = [];
    for (const [key, fieldSchema] of Object.entries(rawShape)) {
      const unwrapped = unwrapZodDef(fieldSchema);
      properties[key] = zodSchemaToJsonSchema(fieldSchema);
      if (!unwrapped.optional) {
        required.push(key);
      }
    }
    out = {
      type: "object",
      properties,
      ...(required.length > 0 ? { required } : {}),
    };
  }

  if (nullable) {
    out.nullable = true;
  }
  return out;
}

export function generateOpenApiComponentSchemas(): Record<string, JsonSchemaObject> {
  return {
    FindingSeverity: zodSchemaToJsonSchema(findingSeveritySchema),
    FindingTriageStatus: zodSchemaToJsonSchema(findingTriageStatusSchema),
    BadgeParams: zodSchemaToJsonSchema(badgeParamsSchema),
    FindingsPatchBody: zodSchemaToJsonSchema(findingsPatchBodySchema),
    FindingsIssueBody: zodSchemaToJsonSchema(findingsIssueBodySchema),
    BulkDismissBody: zodSchemaToJsonSchema(bulkDismissBodySchema),
    ScansCompareQuery: zodSchemaToJsonSchema(scansCompareQuerySchema),
    LocalePreferenceBody: zodSchemaToJsonSchema(localePreferenceBodySchema),
    PolicyEffectivenessQuery: zodSchemaToJsonSchema(policyEffectivenessQuerySchema),
  };
}

export function buildGeneratedOpenApiSpec() {
  const schemas = generateOpenApiComponentSchemas();
  return {
    openapi: "3.1.0" as const,
    info: {
      title: "SecureFlow API",
      version: "1.0.0",
    },
    paths: {
      "/api/badge/{owner}/{repo}": {
        get: { summary: "Repository security badge SVG" },
      },
      "/api/findings": {
        patch: { summary: "Update finding triage status" },
      },
      "/api/findings/bulk-dismiss": {
        post: { summary: "Bulk dismiss findings" },
      },
      "/api/scans/compare": {
        get: { summary: "Compare two scan runs" },
      },
    },
    components: {
      schemas,
    },
  };
}

export function detectOpenApiSchemaDrift(
  documented: Record<string, JsonSchemaObject>,
  generated: Record<string, JsonSchemaObject> = generateOpenApiComponentSchemas(),
): OpenApiDriftIssue[] {
  const issues: OpenApiDriftIssue[] = [];

  for (const [name, genSchema] of Object.entries(generated)) {
    const docSchema = documented[name];
    if (!docSchema) {
      issues.push({
        schemaName: name,
        kind: "MISSING_IN_DOC",
        detail: `Schema ${name} is missing from documented OpenAPI components.`,
      });
      continue;
    }

    const genProps = Object.keys(genSchema.properties ?? {});
    const docProps = new Set(Object.keys(docSchema.properties ?? {}));
    for (const prop of genProps) {
      if (!docProps.has(prop)) {
        issues.push({
          schemaName: name,
          kind: "MISSING_PROPERTY",
          detail: `Property ${name}.${prop} exists in Zod schema but is missing from OpenAPI spec.`,
        });
      }
    }

    const docRequired = new Set(docSchema.required ?? []);
    for (const reqField of genSchema.required ?? []) {
      if (!docRequired.has(reqField)) {
        issues.push({
          schemaName: name,
          kind: "MISSING_REQUIRED_FIELD",
          detail: `Required field ${name}.${reqField} is not marked required in OpenAPI spec.`,
        });
      }
    }
  }

  return issues;
}

/**
 * Verifies that all registered API routes appear in the generated OpenAPI spec paths.
 */
export function checkOpenApiRouteCoverage(
  registeredRoutes: readonly string[],
): OpenApiRouteCoverageResult {
  const spec = buildGeneratedOpenApiSpec();
  return auditOpenApiRouteCoverage({
    registeredRoutes,
    documentedPaths: spec.paths,
  });
}
