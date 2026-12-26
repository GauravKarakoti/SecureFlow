import type Groq from "groq-sdk";
import { createLlmProvider } from "@/ai/provider";
import { resolveAiConfig } from "@/ai/model-config";
import type { ScanFinding, FileChange } from "@/lib/armor/scanner";
import type { GateConfig } from "./gate-config";
import { resolveScanModel } from "@/lib/armor/scanner";
import { maskFindingText } from "@/lib/armor/secret-masking";
import { awaitMockLlmLatency, isMockLlmEnabled } from "@/lib/scanner/mock-llm";
import {
  CRITICAL_VERIFICATION_SYSTEM_PROMPT,
  buildCriticalVerificationPrompt,
} from "@/ai/prompt-templates";

/** Default maximum number of verification calls per scan (#2007). */
export const DEFAULT_MAX_VERIFICATION_CALLS = 5;

/** Hard upper limit on verification calls per scan (#2007). */
export const MAX_VERIFICATION_CALLS_LIMIT = 20;

export interface VerificationResult {
  decision: "CONFIRM" | "REJECT";
  reason: string;
  rawResponse?: string;
}

export interface CriticalVerificationOptions {
  gateConfig?: GateConfig | null;
  fileChanges?: FileChange[];
  policies?: Array<{ description: string; [key: string]: unknown }>;
  maxCalls?: number;
  groqClient?: Groq;
  model?: string;
}

/**
 * Parses the raw LLM verification response into a structured decision and reason (#2007).
 */
export function parseVerificationResponse(text: string): VerificationResult {
  if (!text || typeof text !== "string") {
    return {
      decision: "CONFIRM",
      reason: "Empty verification response; retained",
      rawResponse: text,
    };
  }

  const withoutThoughts = text.replace(/<think>[\s\S]*?(<\/think>|$)/gi, "");
  const jsonMatch = withoutThoughts.match(/[\{\[][\s\S]*[\}\]]/);

  if (!jsonMatch) {
    const lower = withoutThoughts.toLowerCase();
    if (
      lower.includes("reject") ||
      lower.includes("unverified") ||
      lower.includes("false positive")
    ) {
      return { decision: "REJECT", reason: withoutThoughts.trim(), rawResponse: text };
    }
    return { decision: "CONFIRM", reason: withoutThoughts.trim(), rawResponse: text };
  }

  try {
    const parsed = JSON.parse(jsonMatch[0]);
    const rawDecision = String(
      parsed.decision ??
        parsed.status ??
        parsed.verdict ??
        (parsed.confirmed === false ? "REJECT" : "CONFIRM"),
    )
      .trim()
      .toUpperCase();

    const decision: "CONFIRM" | "REJECT" =
      rawDecision === "REJECT" || rawDecision === "REJECTED" || rawDecision === "UNVERIFIED"
        ? "REJECT"
        : "CONFIRM";

    const reason = String(
      parsed.reason ?? parsed.explanation ?? parsed.description ?? "No reason provided",
    ).trim();

    return { decision, reason, rawResponse: text };
  } catch {
    return {
      decision: "CONFIRM",
      reason: "Failed to parse verification response JSON",
      rawResponse: text,
    };
  }
}

/**
 * Runs a short secondary verification prompt on a single CRITICAL finding (#2007).
 */
export async function verifySingleCriticalFinding(
  finding: ScanFinding,
  options?: {
    fileChanges?: FileChange[];
    policies?: Array<{ description: string; [key: string]: unknown }>;
    groqClient?: Groq;
    model?: string;
  },
): Promise<VerificationResult> {
  if (!options?.groqClient && isMockLlmEnabled()) {
    await awaitMockLlmLatency();
    return {
      decision: "CONFIRM",
      reason: "MOCK_LLM enabled: bypassed external critical verification call",
    };
  }

  const aiConfig = resolveAiConfig();
  const provider = options?.groqClient
    ? createLlmProvider({ ...aiConfig, provider: "groq" }, { groqClient: options.groqClient })
    : createLlmProvider(aiConfig);
  const model =
    options?.model ?? (aiConfig.provider === "groq" ? resolveScanModel() : aiConfig.model);

  const policyContext =
    options?.policies && options.policies.length > 0
      ? options.policies.map((p, i) => `- Rule ${i + 1}: ${p.description}`).join("\n")
      : "Standard security gate: Flag genuine active high-impact vulnerabilities or secrets. Discard test fixtures, safe mocks, documentation, or non-executable code.";

  const prompt = buildCriticalVerificationPrompt({
    type: finding.type,
    severity: finding.severity,
    fileLocation: finding.fileLocation,
    lineStart: finding.lineStart,
    description: finding.description,
    codeSnippet: finding.codeSnippet,
    policyContext,
  });

  try {
    const response = await provider.chatCompletion({
      messages: [
        {
          role: "system",
          content: CRITICAL_VERIFICATION_SYSTEM_PROMPT,
        },
        {
          role: "user",
          content: prompt,
        },
      ],
      model,
      temperature: 0.1,
      maxTokens: 500,
    });

    const responseText = response.content || "";
    return parseVerificationResponse(responseText);
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : String(err);
    console.warn(`[CriticalVerification] Verification call error: ${errMsg}`);
    return {
      decision: "CONFIRM",
      reason: `Verification error: ${errMsg} (retained)`,
    };
  }
}

/**
 * Runs secondary verification on CRITICAL findings before blocking a PR (#2007).
 * - Confirmed findings remain active and continue to block.
 * - Rejected findings are marked UNVERIFIED (non-blocking) with the verification reason.
 * - Enforces bounded call limit per scan (default 5, max 20).
 */
export async function verifyCriticalFindings(
  findings: ScanFinding[],
  options?: CriticalVerificationOptions,
): Promise<ScanFinding[]> {
  const gateConfig = options?.gateConfig;
  const isEnabled =
    gateConfig?.verifyCritical ??
    gateConfig?.verifyCriticalFindings ??
    process.env.VERIFY_CRITICAL_FINDINGS === "true";

  if (!isEnabled) {
    return findings;
  }

  const rawLimit = gateConfig?.maxVerificationCalls ?? process.env.MAX_VERIFICATION_CALLS;
  const maxCalls = Math.min(
    Math.max(
      1,
      typeof rawLimit === "number" ? rawLimit : Number(rawLimit) || DEFAULT_MAX_VERIFICATION_CALLS,
    ),
    MAX_VERIFICATION_CALLS_LIMIT,
  );

  // Identify CRITICAL findings that have not yet been verified
  const criticalCandidates = findings.filter(
    (f) => f.severity === "CRITICAL" && f.verificationStatus === undefined,
  );

  if (criticalCandidates.length === 0) {
    return findings;
  }

  // Bound the extra calls per scan to maxCalls
  const candidatesToVerify = criticalCandidates.slice(0, maxCalls);

  for (const finding of candidatesToVerify) {
    const result = await verifySingleCriticalFinding(finding, {
      fileChanges: options?.fileChanges,
      policies: options?.policies,
      groqClient: options?.groqClient,
      model: options?.model,
    });

    if (result.decision === "REJECT") {
      finding.verificationStatus = "UNVERIFIED";
      finding.verificationReason = maskFindingText(result.reason);
    } else {
      finding.verificationStatus = "CONFIRMED";
      finding.verificationReason = maskFindingText(result.reason);
    }
  }

  return findings;
}
