import { z } from "zod";

export const PRESET_SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"] as const;
export const PRESET_ACTIONS = ["BLOCK", "REVIEW REQUIRED", "DENY"] as const;

export const policyPresetRuleSchema = z
  .object({
    id: z
      .string()
      .min(3)
      .regex(/^[a-z0-9-]+$/, "Policy ID must be lowercase kebab-case"),
    name: z.string().min(3).max(160),
    description: z.string().min(10).max(600),
    severity: z.enum(PRESET_SEVERITIES),
    action: z.enum(PRESET_ACTIONS).default("REVIEW REQUIRED"),
    guidance: z.string().min(10).max(800),
    rules: z.object({
      conditions: z.array(z.string().min(1)).min(1),
      fileGlobs: z.array(z.string().min(1)).optional(),
      regexPatterns: z.array(z.string().min(1)).optional(),
    }),
  })
  .strict();

export const policyPresetSchema = z
  .object({
    id: z
      .string()
      .min(2)
      .regex(/^[a-z0-9-]+$/, "Preset ID must be lowercase alphanumeric/hyphen"),
    framework: z.string().min(2).max(60),
    name: z.string().min(3).max(120),
    description: z.string().min(10).max(500),
    version: z.string().regex(/^\d+\.\d+\.\d+$/, "Preset version must follow semver (e.g. 1.0.0)"),
    manifests: z.array(z.string().min(1)).min(1),
    packages: z.array(z.string().min(1)).min(1),
    policies: z.array(policyPresetRuleSchema).min(1),
  })
  .strict();

export type PolicyPresetSeverity = (typeof PRESET_SEVERITIES)[number];
export type PolicyPresetAction = (typeof PRESET_ACTIONS)[number];
export type PolicyPresetRule = z.infer<typeof policyPresetRuleSchema>;
export type PolicyPreset = z.infer<typeof policyPresetSchema>;
