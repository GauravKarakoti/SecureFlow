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

/**
 * Computes a basic line-by-line diff between two text strings for side-by-side or unified view.
 */
export function computeTextDiff(oldText: string, newText: string): DiffLine[] {
  const oldLines = oldText.split("\n");
  const newLines = newText.split("\n");

  const diff: DiffLine[] = [];
  let i = 0;
  let j = 0;

  while (i < oldLines.length && j < newLines.length) {
    if (oldLines[i] === newLines[j]) {
      diff.push({ type: "unchanged", content: oldLines[i] });
      i++;
      j++;
    } else {
      // Simple lookahead
      if (oldLines.slice(i + 1).includes(newLines[j])) {
        diff.push({ type: "removed", content: oldLines[i] });
        i++;
      } else if (newLines.slice(j + 1).includes(oldLines[i])) {
        diff.push({ type: "added", content: newLines[j] });
        j++;
      } else {
        diff.push({ type: "removed", content: oldLines[i] });
        diff.push({ type: "added", content: newLines[j] });
        i++;
        j++;
      }
    }
  }

  while (i < oldLines.length) {
    diff.push({ type: "removed", content: oldLines[i] });
    i++;
  }

  while (j < newLines.length) {
    diff.push({ type: "added", content: newLines[j] });
    j++;
  }

  return diff;
}
