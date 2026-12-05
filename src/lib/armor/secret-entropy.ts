/**
 * Deterministic Secret Entropy & False-Positive Context Filter (#2375)
 *
 * Computes Shannon entropy and checks placeholder / test-fixture / documentation
 * contexts so noisy secret alerts are filtered before LLM enrichment or persistence.
 */

export type SecretCandidateVerdict =
  "REAL_SECRET_CANDIDATE" | "LOW_ENTROPY" | "PLACEHOLDER_PATTERN" | "TEST_FIXTURE_CONTEXT";

export interface SecretEntropyClassification {
  verdict: SecretCandidateVerdict;
  isLikelyFalsePositive: boolean;
  entropy: number;
  reason: string;
}

const PLACEHOLDER_REGEX =
  /(?:example|changeme|placeholder|dummy|your[_-]?(?:api[_-]?key|secret|token)|test[_-]?(?:secret|key|token)|sample[_-]?key|replace[_-]?me)/i;

const REPEATED_CHAR_REGEX = /^(.)\1{5,}$/;
const SEQUENTIAL_CHAR_REGEX = /^(?:012345|123456|abcdef|qwerty)/i;

const TEST_OR_DOC_PATH_REGEX =
  /(?:^|\/)(?:tests?|__tests__|__mocks__|fixtures?|examples?|docs?|stories)(?:\/|$)|\.(?:test|spec|stories|md|mdx)\./i;

/**
 * Compute Shannon entropy (bits per character) of a candidate token.
 */
export function computeShannonEntropy(token: string): number {
  if (!token || token.length === 0) return 0;
  const freq = new Map<string, number>();
  for (const ch of token) {
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = token.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return Math.round(entropy * 1000) / 1000;
}

/**
 * Classify a candidate secret string against entropy thresholds and context heuristics.
 */
export function classifySecretCandidate(input: {
  candidate: string;
  fileLocation?: string;
  minEntropy?: number;
}): SecretEntropyClassification {
  const token = input.candidate.trim();
  const minEntropy = input.minEntropy ?? 3.0;
  const entropy = computeShannonEntropy(token);

  if (input.fileLocation && TEST_OR_DOC_PATH_REGEX.test(input.fileLocation)) {
    return {
      verdict: "TEST_FIXTURE_CONTEXT",
      isLikelyFalsePositive: true,
      entropy,
      reason: `Candidate appears in test/documentation path (${input.fileLocation}).`,
    };
  }

  if (
    PLACEHOLDER_REGEX.test(token) ||
    REPEATED_CHAR_REGEX.test(token) ||
    SEQUENTIAL_CHAR_REGEX.test(token)
  ) {
    return {
      verdict: "PLACEHOLDER_PATTERN",
      isLikelyFalsePositive: true,
      entropy,
      reason: "Candidate matches a known placeholder or repeated/sequential dummy pattern.",
    };
  }

  if (token.length < 10 || entropy < minEntropy) {
    return {
      verdict: "LOW_ENTROPY",
      isLikelyFalsePositive: true,
      entropy,
      reason: `Shannon entropy ${entropy} is below threshold ${minEntropy} (length ${token.length}).`,
    };
  }

  return {
    verdict: "REAL_SECRET_CANDIDATE",
    isLikelyFalsePositive: false,
    entropy,
    reason: `High-entropy candidate (${entropy} bits/char) in production context.`,
  };
}

/**
 * Filter out likely false-positive secret findings while keeping non-secret findings untouched.
 */
export function filterNoisySecretFindings<
  T extends { type: string; codeSnippet: string; fileLocation: string },
>(
  findings: readonly T[],
  options: { minEntropy?: number } = {},
): {
  kept: T[];
  filtered: Array<{ finding: T; classification: SecretEntropyClassification }>;
} {
  const kept: T[] = [];
  const filtered: Array<{ finding: T; classification: SecretEntropyClassification }> = [];

  for (const finding of findings) {
    const isSecret = /secret|token|key|credential|password/i.test(finding.type);
    if (!isSecret) {
      kept.push(finding);
      continue;
    }

    // Extract quoted or assigned token value from codeSnippet if present
    const valueMatch = finding.codeSnippet.match(/[:=]\s*["'`]([^"'`\s]{4,})["'`]/);
    const candidate = valueMatch?.[1] ?? finding.codeSnippet.trim();

    const classification = classifySecretCandidate({
      candidate,
      fileLocation: finding.fileLocation,
      minEntropy: options.minEntropy,
    });

    if (classification.isLikelyFalsePositive) {
      filtered.push({ finding, classification });
    } else {
      kept.push(finding);
    }
  }

  return { kept, filtered };
}
