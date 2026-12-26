import { createHash } from "node:crypto";
import { PROMPT_REGISTRY, type PromptTemplateId, type PromptTemplateMeta } from "./prompt-registry";
import promptVersionsLock from "./prompt-versions.lock.json";
import {
  CRITICAL_VERIFICATION_SYSTEM_PROMPT,
  SCANNER_SYSTEM_PROMPT,
  buildCriticalVerificationPrompt,
  buildRemediationPatchPrompt,
  buildScannerUserPrompt,
} from "./prompt-templates";
import { SYSTEM_PROMPT as EXPLANATION_SYSTEM_PROMPT } from "./flows/security-explanation-schemas";
import { __internal as securityHelpersInternal } from "./flows/security-helpers";
import { __web3Internal as web3Internal } from "./flows/web3-security-explanations";
import { __internal as heistInternal } from "./flows/heist-message-stream";

export interface PromptContentDigest {
  id: PromptTemplateId;
  version: string;
  sha256: string;
}

export type PromptVersionLock = Record<PromptTemplateId, { version: string; sha256: string }>;

function sha256(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

function buildCanonicalTemplatePayload(id: PromptTemplateId): string {
  switch (id) {
    case "scanner.pr":
      return [
        "===SYSTEM===",
        SCANNER_SYSTEM_PROMPT,
        "===USER===",
        buildScannerUserPrompt({
          policyInstructions: "__POLICY_INSTRUCTIONS__",
          languageHintsSection: "__LANGUAGE_HINTS__",
          batchContent: "__BATCH_CONTENT__",
        }),
      ].join("\n");

    case "explanation.security":
      return [
        "===SYSTEM===",
        EXPLANATION_SYSTEM_PROMPT,
        "===USER===",
        securityHelpersInternal.buildPrompt({
          findingType: "Vulnerability",
          severity: "HIGH",
          description: "__FINDING_DESCRIPTION__",
          codeSnippet: "__CODE_SNIPPET__",
          fileLocation: "src/app.ts",
        }),
      ].join("\n");

    case "explanation.web3":
      return (["solidity", "rust-soroban", "zk-circuit", "generic-web3"] as const)
        .map((ecosystem) =>
          [
            `===ECOSYSTEM:${ecosystem}:SYSTEM===`,
            web3Internal.ECOSYSTEM_SYSTEM_PROMPTS[ecosystem],
            `===ECOSYSTEM:${ecosystem}:USER===`,
            web3Internal.ECOSYSTEM_PROMPT_BUILDERS[ecosystem]({
              findingType: "Reentrancy Vulnerability",
              severity: "CRITICAL",
              description: "__WEB3_DESCRIPTION__",
              codeSnippet: "__WEB3_SNIPPET__",
              fileLocation: "contracts/Vault.sol",
            }),
          ].join("\n"),
        )
        .join("\n");

    case "remediation.patch":
      return buildRemediationPatchPrompt({
        filePath: "src/auth/login.ts",
        description: "__VULNERABILITY_DESCRIPTION__",
        threatIntelContext: "__THREAT_INTEL__",
        code: "__SOURCE_CODE__",
      });

    case "verification.critical":
      return [
        "===SYSTEM===",
        CRITICAL_VERIFICATION_SYSTEM_PROMPT,
        "===USER===",
        buildCriticalVerificationPrompt({
          type: "Secret",
          severity: "CRITICAL",
          fileLocation: "src/config.ts",
          lineStart: 12,
          description: "__FINDING_DESCRIPTION__",
          codeSnippet: "__CODE_SNIPPET__",
          policyContext: "__POLICY_CONTEXT__",
        }),
      ].join("\n");

    case "explanation.heist":
      return [
        "===SYSTEM===",
        heistInternal.SYSTEM_PROMPT,
        "===USER===",
        heistInternal.buildPrompt({
          projectName: "__PROJECT_NAME__",
          score: 88,
          rank: "A",
          findingsCount: 2,
        }),
      ].join("\n");
  }
}

export function computePromptDigests(
  registry: readonly PromptTemplateMeta[] = PROMPT_REGISTRY,
): PromptContentDigest[] {
  return registry.map((entry) => ({
    id: entry.id,
    version: entry.version,
    sha256: sha256(buildCanonicalTemplatePayload(entry.id)),
  }));
}

export function findPromptLockViolations(
  digests: readonly PromptContentDigest[],
  lock: Record<string, { version: string; sha256: string }>,
  registry: readonly PromptTemplateMeta[] = PROMPT_REGISTRY,
): string[] {
  const metaById = new Map(registry.map((item) => [item.id, item]));
  const violations: string[] = [];

  for (const digest of digests) {
    const locked = lock[digest.id];
    const meta = metaById.get(digest.id);
    const versionConst = meta?.versionConstant ?? "version constant";

    if (!locked) {
      violations.push(
        `Prompt "${digest.id}" is missing from src/ai/prompt-versions.lock.json. Add { version: "${digest.version}", sha256: "${digest.sha256}" }.`,
      );
      continue;
    }

    if (digest.sha256 !== locked.sha256 && digest.version === locked.version) {
      violations.push(
        `Prompt "${digest.id}" changed without bumping ${versionConst} (still "${digest.version}"). Bump the version and update src/ai/prompt-versions.lock.json.`,
      );
      continue;
    }

    if (digest.version !== locked.version || digest.sha256 !== locked.sha256) {
      violations.push(
        `Prompt "${digest.id}" lock mismatch (current=${digest.version}/${digest.sha256.slice(0, 12)}, lock=${locked.version}/${locked.sha256.slice(0, 12)}). Update src/ai/prompt-versions.lock.json.`,
      );
    }
  }

  for (const lockedId of Object.keys(lock)) {
    if (!metaById.has(lockedId as PromptTemplateId)) {
      violations.push(`Lock entry "${lockedId}" is no longer registered in PROMPT_REGISTRY.`);
    }
  }

  return violations;
}

export interface PromptIntegrityStatus {
  valid: boolean;
  violations: string[];
}

let cachedIntegrityStatus: PromptIntegrityStatus | null = null;

/**
 * Verifies registered prompt templates against `src/ai/prompt-versions.lock.json`.
 * Cached per process so runtime callers pay the SHA-256 cost at most once.
 */
export function verifyPromptRegistryLock(forceRefresh = false): PromptIntegrityStatus {
  if (!cachedIntegrityStatus || forceRefresh) {
    const violations = findPromptLockViolations(
      computePromptDigests(),
      promptVersionsLock as PromptVersionLock,
    );
    cachedIntegrityStatus = {
      valid: violations.length === 0,
      violations,
    };
  }
  return {
    valid: cachedIntegrityStatus.valid,
    violations: [...cachedIntegrityStatus.violations],
  };
}
