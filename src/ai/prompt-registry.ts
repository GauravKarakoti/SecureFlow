import { SCANNER_PROMPT_VERSION } from "@/lib/scanner/detection-limits";
import {
  CRITICAL_VERIFICATION_PROMPT_VERSION,
  HEIST_MESSAGE_PROMPT_VERSION,
  REMEDIATION_PATCH_PROMPT_VERSION,
  WEB3_EXPLANATION_PROMPT_VERSION,
} from "./prompt-templates";

/**
 * Fallback label for legacy scans and findings created before prompt version
 * tracking (#3202).
 */
export const UNKNOWN_PROMPT_VERSION = "unknown";

/**
 * Current explanation prompt version (kept aligned with `EXPLANATION_PROMPT_VERSION`
 * in `src/lib/explanation-cache.ts`).
 */
export const EXPLANATION_PROMPT_VERSION = "v1";

/**
 * Normalizes a persisted or supplied prompt version string, mapping missing or
 * blank values (such as legacy unversioned scans/findings) to `"unknown"`.
 */
export function normalizePromptVersion(version?: string | null): string {
  if (typeof version !== "string") return UNKNOWN_PROMPT_VERSION;
  const trimmed = version.trim();
  return trimmed.length > 0 ? trimmed : UNKNOWN_PROMPT_VERSION;
}

export type PromptTemplateId =
  | "scanner.pr"
  | "explanation.security"
  | "explanation.web3"
  | "remediation.patch"
  | "verification.critical"
  | "explanation.heist";

export interface PromptTemplateMeta {
  id: PromptTemplateId;
  name: string;
  version: string;
  versionConstant: string;
  sourceFile: string;
  description: string;
}

export const PROMPT_REGISTRY: readonly PromptTemplateMeta[] = [
  {
    id: "scanner.pr",
    name: "PR Security Scanner",
    version: SCANNER_PROMPT_VERSION,
    versionConstant: "SCANNER_PROMPT_VERSION",
    sourceFile: "src/lib/armor/scanner.ts",
    description:
      "Consolidated pull-request vulnerability and secret analysis system and user prompt.",
  },
  {
    id: "explanation.security",
    name: "Security Finding Explanation",
    version: EXPLANATION_PROMPT_VERSION,
    versionConstant: "EXPLANATION_PROMPT_VERSION",
    sourceFile: "src/ai/flows/security-helpers.ts",
    description:
      "Structured finding explanation and remediation guidance prompt with untrusted-code isolation.",
  },
  {
    id: "explanation.web3",
    name: "Web3 Ecosystem Security Explanation",
    version: WEB3_EXPLANATION_PROMPT_VERSION,
    versionConstant: "WEB3_EXPLANATION_PROMPT_VERSION",
    sourceFile: "src/ai/flows/web3-security-explanations.ts",
    description:
      "Ecosystem-specific Solidity, Rust/Soroban, ZK circuit, and generic Web3 explanation prompts.",
  },
  {
    id: "remediation.patch",
    name: "Remediation Patch Generator",
    version: REMEDIATION_PATCH_PROMPT_VERSION,
    versionConstant: "REMEDIATION_PATCH_PROMPT_VERSION",
    sourceFile: "src/ai/flows/generate-remediation-patch.ts",
    description: "Unified diff security remediation generator prompt.",
  },
  {
    id: "verification.critical",
    name: "Critical Finding Verification",
    version: CRITICAL_VERIFICATION_PROMPT_VERSION,
    versionConstant: "CRITICAL_VERIFICATION_PROMPT_VERSION",
    sourceFile: "src/lib/scanner/critical-verification.ts",
    description: "Secondary verification prompt for gating CRITICAL severity findings.",
  },
  {
    id: "explanation.heist",
    name: "Heist Audit Summary Briefing",
    version: HEIST_MESSAGE_PROMPT_VERSION,
    versionConstant: "HEIST_MESSAGE_PROMPT_VERSION",
    sourceFile: "src/ai/flows/heist-message-stream.ts",
    description: "Themed share-link audit briefing persona and bounded summary prompt.",
  },
] as const;

export function getActivePromptVersion(id: PromptTemplateId = "scanner.pr"): string {
  const entry = PROMPT_REGISTRY.find((item) => item.id === id);
  return entry ? entry.version : UNKNOWN_PROMPT_VERSION;
}

export {
  SCANNER_PROMPT_VERSION,
  WEB3_EXPLANATION_PROMPT_VERSION,
  REMEDIATION_PATCH_PROMPT_VERSION,
  CRITICAL_VERIFICATION_PROMPT_VERSION,
  HEIST_MESSAGE_PROMPT_VERSION,
};
