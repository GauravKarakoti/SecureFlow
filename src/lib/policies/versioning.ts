import { z } from "zod";
import { STORED_SEVERITIES, type StoredSeverity } from "@/lib/severity";

export const POLICY_SEVERITIES = STORED_SEVERITIES;

export const POLICY_NAME_MAX_LENGTH = 128;
export const POLICY_DESCRIPTION_MAX_LENGTH = 4096;
export const POLICY_ACTION_MAX_LENGTH = 64;
export const POLICY_HELP_URL_MAX_LENGTH = 512;
export const POLICY_GUIDANCE_MAX_LENGTH = 1024;

export type PolicyFieldName =
  "name" | "description" | "severity" | "action" | "rules" | "helpUrl" | "guidance";

export type PolicyFieldErrors = Partial<Record<PolicyFieldName, string>>;

/**
 * Extracts a single actionable message per form field from Zod validation issues.
 */
export function extractPolicyFieldErrors(issues: readonly z.ZodIssue[]): PolicyFieldErrors {
  const errors: PolicyFieldErrors = {};
  for (const issue of issues) {
    const key = issue.path[0];
    if (
      typeof key === "string" &&
      (key === "name" ||
        key === "description" ||
        key === "severity" ||
        key === "action" ||
        key === "rules" ||
        key === "helpUrl" ||
        key === "guidance") &&
      !errors[key]
    ) {
      errors[key] = issue.message;
    }
  }
  return errors;
}

export const editPolicySchema = z.object({
  templateId: z.string().trim().min(1, "Missing policy template ID").max(64),
  description: z
    .string()
    .trim()
    .min(1, "Policy description cannot be empty")
    .max(
      POLICY_DESCRIPTION_MAX_LENGTH,
      `Policy description cannot exceed ${POLICY_DESCRIPTION_MAX_LENGTH} characters`,
    ),
  severity: z.enum(STORED_SEVERITIES as unknown as [string, ...string[]]),
  action: z
    .string()
    .trim()
    .min(1, "Policy action cannot be empty")
    .max(
      POLICY_ACTION_MAX_LENGTH,
      `Policy action cannot exceed ${POLICY_ACTION_MAX_LENGTH} characters`,
    )
    .optional(),
  helpUrl: z
    .string()
    .trim()
    .max(
      POLICY_HELP_URL_MAX_LENGTH,
      `Policy helpUrl cannot exceed ${POLICY_HELP_URL_MAX_LENGTH} characters`,
    )
    .optional()
    .nullable()
    .refine((url) => !url || url === "" || url.startsWith("https://"), {
      message: "Policy helpUrl must use https:// protocol",
    }),
  guidance: z
    .string()
    .trim()
    .max(
      POLICY_GUIDANCE_MAX_LENGTH,
      `Policy guidance cannot exceed ${POLICY_GUIDANCE_MAX_LENGTH} characters`,
    )
    .optional()
    .nullable(),
});

export type EditPolicyInput = z.infer<typeof editPolicySchema>;

export const createPolicySchema = z
  .object({
    name: z
      .string()
      .trim()
      .min(1, "Policy name cannot be empty")
      .max(
        POLICY_NAME_MAX_LENGTH,
        `Policy name cannot exceed ${POLICY_NAME_MAX_LENGTH} characters`,
      ),
    description: z
      .string()
      .trim()
      .min(1, "Policy description cannot be empty")
      .max(
        POLICY_DESCRIPTION_MAX_LENGTH,
        `Policy description cannot exceed ${POLICY_DESCRIPTION_MAX_LENGTH} characters`,
      ),
    severity: z.enum(STORED_SEVERITIES as unknown as [string, ...string[]]),
    action: z
      .string()
      .trim()
      .min(1, "Policy action cannot be empty")
      .max(
        POLICY_ACTION_MAX_LENGTH,
        `Policy action cannot exceed ${POLICY_ACTION_MAX_LENGTH} characters`,
      )
      .optional()
      .default("REVIEW REQUIRED"),
    rules: z
      .union([
        z.array(z.string().trim().max(256)).max(50),
        z.object({ conditions: z.array(z.string().trim().max(256)).max(50) }),
      ])
      .optional()
      .default([]),
    enabled: z.boolean().optional().default(true),
    enforcementMode: z
      .string()
      .trim()
      .transform((v) => v.toUpperCase())
      .pipe(z.enum(["ENFORCE", "SHADOW"]))
      .optional()
      .default("ENFORCE"),
    complianceTags: z.array(z.string().trim().max(64)).max(20).optional().default([]),
    helpUrl: z
      .string()
      .trim()
      .max(
        POLICY_HELP_URL_MAX_LENGTH,
        `Policy helpUrl cannot exceed ${POLICY_HELP_URL_MAX_LENGTH} characters`,
      )
      .optional()
      .nullable()
      .refine((url) => !url || url === "" || url.startsWith("https://"), {
        message: "Policy helpUrl must use https:// protocol",
      }),
    guidance: z
      .string()
      .trim()
      .max(
        POLICY_GUIDANCE_MAX_LENGTH,
        `Policy guidance cannot exceed ${POLICY_GUIDANCE_MAX_LENGTH} characters`,
      )
      .optional()
      .nullable(),
  })
  .strict();

export type CreatePolicyInput = z.infer<typeof createPolicySchema>;

export const rollbackPolicySchema = z.object({
  templateId: z.string().trim().min(1, "Missing policy template ID").max(64),
  versionId: z.string().trim().min(1, "Missing target version ID").max(64),
});

export type RollbackPolicyInput = z.infer<typeof rollbackPolicySchema>;

export const deletePolicySchema = z.object({
  templateId: z.string().trim().min(1, "Missing policy template ID").max(64),
});

export type DeletePolicyInput = z.infer<typeof deletePolicySchema>;

export interface PolicyVersionDto {
  id: string;
  policyTemplateId: string;
  versionNumber: number;
  name: string;
  description: string;
  severity: string;
  action: string;
  rules: unknown;
  helpUrl?: string | null;
  guidance?: string | null;
  isActive?: boolean | null;
  changeType?: string | null;
  createdAt: string;
  editor: {
    id: string;
    name?: string | null;
    email?: string | null;
    codename?: string | null;
  };
}

export interface DiffLine {
  type: "added" | "removed" | "unchanged";
  content: string;
}

export interface PolicyMetadataFieldChange {
  field: "Severity" | "Action" | "Guidance" | "Help URL";
  from: string;
  to: string;
}

/**
 * Compares structured policy attributes between two versions so UI diff views
 * highlight non-description edits (severity, enforcement action, guidance, help URL).
 */
export function computePolicyMetadataChanges(
  oldVersion: {
    severity?: string | null;
    action?: string | null;
    guidance?: string | null;
    helpUrl?: string | null;
  },
  newVersion: {
    severity?: string | null;
    action?: string | null;
    guidance?: string | null;
    helpUrl?: string | null;
  },
): PolicyMetadataFieldChange[] {
  const changes: PolicyMetadataFieldChange[] = [];
  const pairs: Array<[PolicyMetadataFieldChange["field"], string, string]> = [
    ["Severity", oldVersion.severity || "—", newVersion.severity || "—"],
    ["Action", oldVersion.action || "—", newVersion.action || "—"],
    ["Guidance", oldVersion.guidance || "—", newVersion.guidance || "—"],
    ["Help URL", oldVersion.helpUrl || "—", newVersion.helpUrl || "—"],
  ];

  for (const [field, from, to] of pairs) {
    if (from !== to) {
      changes.push({ field, from, to });
    }
  }
  return changes;
}

/**
 * Computes an LCS-based line-by-line diff between two text strings.
 */
export function computeTextDiff(oldText: string, newText: string): DiffLine[] {
  const oldLines = oldText.split("\n");
  const newLines = newText.split("\n");
  const m = oldLines.length;
  const n = newLines.length;

  // Build bottom-up LCS table so repeated or inserted lines align accurately
  const dp: number[][] = Array.from({ length: m + 1 }, () => new Array<number>(n + 1).fill(0));
  for (let i = m - 1; i >= 0; i--) {
    for (let j = n - 1; j >= 0; j--) {
      if (oldLines[i] === newLines[j]) {
        dp[i]![j] = 1 + dp[i + 1]![j + 1]!;
      } else {
        dp[i]![j] = Math.max(dp[i + 1]![j]!, dp[i]![j + 1]!);
      }
    }
  }

  const diff: DiffLine[] = [];
  let i = 0;
  let j = 0;

  while (i < m && j < n) {
    if (oldLines[i] === newLines[j]) {
      diff.push({ type: "unchanged", content: oldLines[i]! });
      i++;
      j++;
    } else if (dp[i + 1]![j]! >= dp[i]![j + 1]!) {
      diff.push({ type: "removed", content: oldLines[i]! });
      i++;
    } else {
      diff.push({ type: "added", content: newLines[j]! });
      j++;
    }
  }

  while (i < m) {
    diff.push({ type: "removed", content: oldLines[i]! });
    i++;
  }

  while (j < n) {
    diff.push({ type: "added", content: newLines[j]! });
    j++;
  }

  return diff;
}
