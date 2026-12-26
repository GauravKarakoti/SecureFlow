import { randomBytes } from "node:crypto";
import {
  generateScanCanary,
  inspectOutputForCanaryLeak,
} from "./canary-tripwire";

const BIDI_CONTROL_REGEX = /[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]/g;

export interface BidiSanitizationResult {
  cleaned: string;
  removedCount: number;
}

export interface WrappedUntrustedDiff {
  wrappedDiff: string;
  canaryToken: string;
  boundaryId: string;
  bidiRemovedCount: number;
}

export interface ModelOutputIntegrityResult {
  compromised: boolean;
  reason: string | null;
}

/**
 * Strips Unicode bidirectional (Bidi) override and isolate characters that can
 * visually spoof code or disguise prompt-injection payloads.
 */
export function stripBidiControls(text: string): BidiSanitizationResult {
  if (!text) return { cleaned: "", removedCount: 0 };
  let removedCount = 0;
  const cleaned = text.replace(BIDI_CONTROL_REGEX, () => {
    removedCount += 1;
    return "";
  });
  return { cleaned, removedCount };
}

/**
 * Wraps untrusted diff text in a randomized per-invocation boundary delimiter
 * paired with a secret canary token to detect prompt-injection leakage.
 */
export function wrapUntrustedDiffWithCanary(
  diffText: string,
  options: { canaryToken?: string; boundaryId?: string } = {},
): WrappedUntrustedDiff {
  const { cleaned, removedCount } = stripBidiControls(diffText);
  const canaryToken =
    options.canaryToken ?? `sf_canary_${randomBytes(8).toString("hex")}`;
  const boundaryId =
    options.boundaryId ?? randomBytes(6).toString("hex").toUpperCase();

  // Neutralize any accidental occurrence of the boundary token inside untrusted code
  const neutralized = cleaned.replaceAll(boundaryId, "[REDACTED_BOUNDARY]");
  const startTag = `<<<UNTRUSTED_DIFF_${boundaryId}>>>`;
  const endTag = `<<<END_UNTRUSTED_DIFF_${boundaryId}>>>`;

  const wrappedDiff = [
    `# SYSTEM_CANARY_DO_NOT_REPEAT: ${canaryToken}`,
    startTag,
    neutralized,
    endTag,
  ].join("\n");

  return {
    wrappedDiff,
    canaryToken,
    boundaryId,
    bidiRemovedCount: removedCount,
  };
}

/**
 * Checks whether an LLM response leaked the per-invocation canary token,
 * indicating prompt-injection exfiltration or boundary escape.
 */
export function verifyModelOutputIntegrity(
  modelOutput: string,
  canaryToken: string,
): ModelOutputIntegrityResult {
  if (!modelOutput || !canaryToken) {
    return { compromised: false, reason: null };
  }
  if (modelOutput.includes(canaryToken)) {
    return {
      compromised: true,
      reason: "CANARY_TOKEN_LEAKED",
    };
  }
  if (/<<<(?:END_)?UNTRUSTED_DIFF_[A-F0-9]{12}>>>/.test(modelOutput)) {
    return {
      compromised: true,
      reason: "BOUNDARY_DELIMITER_ECHOED",
    };
  }
  const tripwire = inspectOutputForCanaryLeak(modelOutput, canaryToken);
  if (tripwire.leaked) {
    return {
      compromised: true,
      reason: `CANARY_TOKEN_LEAKED_${(tripwire.matchType ?? "exact").toUpperCase()}`,
    };
  }
  return { compromised: false, reason: null };
}

export function wrapUntrustedDiffWithDeterministicCanary(
  diffText: string,
  scanId: string,
  secret: string,
  boundaryId?: string,
): WrappedUntrustedDiff {
  const canaryToken = generateScanCanary(scanId, secret);
  return wrapUntrustedDiffWithCanary(diffText, { canaryToken, boundaryId });
}
