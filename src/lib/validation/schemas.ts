import { z } from "zod";
import { SUPPORTED_LOCALES } from "@/lib/i18n/config";
import { DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT } from "@/lib/pagination/cursor";
import { MAX_BULK_TRIAGE } from "@/lib/triage/statuses";
import { validateOutboundUrlSafety } from "./ssrf-config-guard";
import {
  inspectCanonicalPayloadSafety,
  type CanonicalJsonGuardOptions,
} from "@/lib/serialization/safe-canonical-json";

/**
 * Shared Zod schemas & strict validation primitives for SecureFlow public APIs (#2546).
 *
 * Every shared object schema uses `.strict()` so unexpected / unknown fields are
 * rejected consistently with HTTP 400 `BAD_REQUEST` and field-level `details`.
 */

const ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const SLUG_PATTERN = /^[A-Za-z0-9._-]{1,100}$/;

export function nonEmptyIdSchema(label: string = "id") {
  return z
    .string({ message: `${label} is required` })
    .trim()
    .min(1, `${label} cannot be empty`)
    .max(128, `${label} exceeds maximum length of 128`)
    .regex(ID_PATTERN, `${label} contains invalid characters`);
}

export function safeSlugSchema(label: string = "slug") {
  return z
    .string({ message: `${label} is required` })
    .trim()
    .min(1, `${label} cannot be empty`)
    .max(100, `${label} exceeds maximum length of 100`)
    .regex(SLUG_PATTERN, `${label} contains invalid characters`);
}

/**
 * Parse a positive integer query string. When `clampMax` is true, values above `max`
 * clamp cleanly (preserving pagination contract); otherwise values outside `[min, max]`
 * fail validation with HTTP 400.
 */
export function intQuerySchema(options: {
  label: string;
  min: number;
  max: number;
  defaultValue?: number;
  clampMax?: boolean;
}) {
  const { label, min, max, defaultValue, clampMax = false } = options;

  return z
    .union([z.string(), z.array(z.string())])
    .optional()
    .transform((raw, ctx): number | undefined => {
      const value = Array.isArray(raw) ? raw[0] : raw;
      if (value === undefined || value.trim() === "") {
        return defaultValue;
      }
      const trimmed = value.trim();
      if (!/^-?\d+$/.test(trimmed)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: `${label} must be an integer between ${min} and ${max}`,
        });
        return z.NEVER;
      }
      const parsed = Number.parseInt(trimmed, 10);
      if (parsed < min) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: `${label} must be at least ${min}`,
        });
        return z.NEVER;
      }
      if (parsed > max) {
        if (clampMax) {
          return max;
        }
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: `${label} must be at most ${max}`,
        });
        return z.NEVER;
      }
      return parsed;
    });
}

export const isoDateQuerySchema = z
  .string()
  .trim()
  .min(1, "Date parameter cannot be empty")
  .refine((val) => !Number.isNaN(Date.parse(val)), "Must be a valid ISO-8601 date or timestamp");

export const findingSeveritySchema = z.enum(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"], {
  message: "Invalid severity. Allowed values: CRITICAL, HIGH, MEDIUM, LOW, INFO",
});

export const findingConfidenceSchema = z.enum(["HIGH", "MEDIUM", "LOW"], {
  message: "Invalid confidence. Allowed values: HIGH, MEDIUM, LOW",
});

export const findingTriageStatusSchema = z.enum(["OPEN", "RESOLVED", "FALSE_POSITIVE", "IGNORED"], {
  message: "Invalid triageStatus. Allowed values: OPEN, RESOLVED, FALSE_POSITIVE, IGNORED",
});

export const bulkTriageStatusSchema = z.enum(
  ["OPEN", "RESOLVED", "FALSE_POSITIVE", "IGNORED", "DISMISSED"],
  {
    message: "Invalid status. Allowed values: OPEN, RESOLVED, FALSE_POSITIVE, IGNORED, DISMISSED",
  },
);

export const idParamsSchema = z
  .object({
    id: nonEmptyIdSchema("id"),
  })
  .strict();

export const badgeParamsSchema = z
  .object({
    owner: safeSlugSchema("owner"),
    repo: safeSlugSchema("repo"),
  })
  .strict();

export const badgeQuerySchema = z
  .object({
    style: z.enum(["flat", "flat-square", "plastic"]).optional(),
  })
  .strict();

export const findingsListQuerySchema = z
  .object({
    limit: intQuerySchema({
      label: "limit",
      min: 1,
      max: MAX_PAGE_LIMIT,
      defaultValue: DEFAULT_PAGE_LIMIT,
      clampMax: true,
    }),
    cursor: z.string().trim().min(1).max(512).optional(),
    severity: z
      .string()
      .trim()
      .transform((v) => v.toUpperCase())
      .pipe(findingSeveritySchema)
      .optional(),
    confidence: z
      .string()
      .trim()
      .transform((v) => v.toUpperCase())
      .pipe(findingConfidenceSchema)
      .optional(),
    type: z.string().trim().min(1).max(100).optional(),
    category: z.string().trim().min(1).max(64).optional(),
    cwe: z.string().trim().min(1).max(32).optional(),
    owasp: z.string().trim().min(1).max(64).optional(),
    repositoryId: nonEmptyIdSchema("repositoryId").optional(),
    tag: z
      .string()
      .trim()
      .min(1)
      .max(64)
      .transform((v) => v.toUpperCase())
      .optional(),
    tab: z.string().trim().min(1).max(64).optional(),
    source: z.string().trim().min(1).max(64).optional(),
  })
  .strict();

export const findingsPatchBodySchema = z
  .object({
    triageStatus: findingTriageStatusSchema.optional(),
    severity: findingSeveritySchema.optional(),
    note: z.string().max(2000).nullable().optional(),
  })
  .strict()
  .refine((data) => data.triageStatus !== undefined || data.severity !== undefined, {
    message: "At least one of triageStatus or severity must be provided",
  });

export const findingsIssueBodySchema = z
  .object({
    title: z.string().trim().min(1, "title cannot be empty").max(256).optional(),
    body: z.string().max(65_535).optional(),
    labels: z.array(z.string().trim().min(1).max(50)).max(10).optional(),
  })
  .strict();

export const bulkDismissBodySchema = z
  .object({
    items: z
      .array(
        z
          .object({
            repositoryId: nonEmptyIdSchema("repositoryId"),
            fingerprint: z.string().trim().min(1, "fingerprint cannot be empty").max(256),
          })
          .strict(),
      )
      .min(1, "At least one finding target is required")
      .max(MAX_BULK_TRIAGE, `Cannot triage more than ${MAX_BULK_TRIAGE} findings at once`),
    status: bulkTriageStatusSchema.optional(),
    reason: z.string().max(256).nullable().optional(),
    note: z.string().max(2000).nullable().optional(),
    expiresAt: z.string().trim().nullable().optional(),
  })
  .strict();

export const scansCompareQuerySchema = z
  .object({
    pullRequestId: nonEmptyIdSchema("pullRequestId").optional(),
    baseScanId: nonEmptyIdSchema("baseScanId").optional(),
    targetScanId: nonEmptyIdSchema("targetScanId").optional(),
  })
  .strict()
  .refine((data) => Boolean(data.pullRequestId || (data.baseScanId && data.targetScanId)), {
    message: "Either pullRequestId or both baseScanId and targetScanId are required",
  });

export const localePreferenceBodySchema = z
  .object({
    locale: z
      .string({ message: "locale is required" })
      .trim()
      .transform((val) => val.toLowerCase())
      .refine(
        (val): val is (typeof SUPPORTED_LOCALES)[number] =>
          (SUPPORTED_LOCALES as readonly string[]).includes(val),
        {
          message: `Unsupported locale. Allowed values: ${SUPPORTED_LOCALES.join(", ")}`,
        },
      ),
  })
  .strict();

export const policyEffectivenessQuerySchema = z
  .object({
    days: intQuerySchema({
      label: "days",
      min: 1,
      max: 365,
      defaultValue: 30,
      clampMax: false,
    }),
  })
  .strict();

export const createApiTokenBodySchema = z
  .object({
    name: z.string({ message: "Token name is required" }).trim().min(1).max(100),
    scopes: z.array(z.string().trim().min(1).max(64)).min(1).max(32).optional(),
    expiresInDays: z.number().int().min(1).max(365).nullable().optional(),
  })
  .strict();

export const auditLogQuerySchema = z
  .object({
    limit: intQuerySchema({
      label: "limit",
      min: 1,
      max: MAX_PAGE_LIMIT,
      defaultValue: DEFAULT_PAGE_LIMIT,
      clampMax: true,
    }),
    cursor: z.string().trim().min(1).max(512).optional(),
    action: z.string().trim().min(1).max(100).optional(),
    decision: z.string().trim().min(1).max(64).optional(),
    search: z.string().trim().min(1).max(200).optional(),
    mergedCritical: z.enum(["0", "1", "true", "false"]).optional(),
  })
  .strict();

export const complianceExportQuerySchema = z
  .object({
    format: z
      .string()
      .trim()
      .transform((v) => v.toLowerCase())
      .pipe(z.enum(["json", "sarif", "pdf", "html"]))
      .optional(),
    repositoryId: nonEmptyIdSchema("repositoryId").optional(),
    framework: z.string().trim().min(1).max(64).optional(),
    from: isoDateQuerySchema.optional(),
    to: isoDateQuerySchema.optional(),
    limit: intQuerySchema({
      label: "limit",
      min: 1,
      max: 2000,
      defaultValue: 500,
      clampMax: true,
    }),
  })
  .strict();

export const metricsLandingQuerySchema = z
  .object({
    format: z.enum(["json", "prometheus"]).optional(),
  })
  .strict();

export const privacyAccountDeleteBodySchema = z
  .object({
    confirmation: z
      .string({ message: "confirmation is required" })
      .trim()
      .min(1, "Please type your account name to confirm deletion.")
      .max(200),
  })
  .strict();

export const changelogMarkReadBodySchema = z
  .object({
    version: z
      .string()
      .trim()
      .min(1, "version cannot be empty")
      .max(64, "version exceeds maximum length of 64")
      .optional(),
  })
  .strict();

export function ssrfSafeUrlSchema(options: { allowHttpsOnly?: boolean } = {}) {
  return z
    .string()
    .trim()
    .superRefine((val, ctx) => {
      const check = validateOutboundUrlSafety(val, options);
      if (!check.safe) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: `Unsafe outbound URL (${check.reason ?? "INVALID_URL"})`,
        });
      }
    });
}

/**
 * Validates incoming JSON request payloads against nesting depth, key count,
 * circular-reference, prototype-pollution key, and non-finite number limits.
 */
export function canonicalJsonPayloadSchema(options: CanonicalJsonGuardOptions = {}) {
  return z.unknown().superRefine((val, ctx) => {
    const report = inspectCanonicalPayloadSafety(val, options);
    if (!report.safe) {
      const first = report.issues[0];
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: `Unsafe JSON payload (${first.code} at ${first.path}): ${first.detail}`,
      });
    }
  });
}
