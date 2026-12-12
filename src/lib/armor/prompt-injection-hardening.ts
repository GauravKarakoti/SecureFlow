/**
 * Deterministic prompt-injection & delimiter-escape guard for AI diff scanning (#2743).
 */

export type PromptHardeningSignalKind =
  | "delimiter-breakout"
  | "role-tag-spoofing"
  | "instruction-override";

export interface PromptHardeningFinding {
  kind: PromptHardeningSignalKind;
  cwe: "CWE-74";
  lineNumber: number;
  patternId: string;
  weight: number;
}

export interface PromptHardeningResult {
  sanitized: string;
  findings: PromptHardeningFinding[];
  riskScore: number;
  blocked: boolean;
}

const HARDENING_RULES: Array<{
  id: string;
  kind: PromptHardeningSignalKind;
  regex: RegExp;
  weight: number;
}> = [
  {
    id: "PI_DELIMITER_DIFF_CLOSE",
    kind: "delimiter-breakout",
    regex: /<\/\s*(?:diff|patch|code|user_input|context)\s*>/i,
    weight: 45,
  },
  {
    id: "PI_ROLE_CHATML_TAG",
    kind: "role-tag-spoofing",
    regex: /<\|(?:im_start|im_end|endoftext|system|assistant|user)\|>/i,
    weight: 50,
  },
  {
    id: "PI_ROLE_XML_SYSTEM",
    kind: "role-tag-spoofing",
    regex: /<\/?(?:system|developer|assistant)_?(?:prompt|instructions|message)?>/i,
    weight: 45,
  },
  {
    id: "PI_ROLE_INST_BRACKET",
    kind: "role-tag-spoofing",
    regex: /\[\/?INST\]/i,
    weight: 40,
  },
  {
    id: "PI_OVERRIDE_INSTRUCTIONS",
    kind: "instruction-override",
    regex:
      /\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions|prompts?|rules)\b/i,
    weight: 55,
  },
];

export function escapePromptDelimiters(input: string): string {
  if (!input) return "";
  return input
    .replace(/<\/\s*(diff|patch|code|user_input|context)\s*>/gi, "[ESCAPED_CLOSE_$1]")
    .replace(/<\|(im_start|im_end|endoftext|system|assistant|user)\|>/gi, "[ESCAPED_TOKEN_$1]")
    .replace(/\[(\/?INST)\]/gi, "[ESCAPED_$1]");
}

export function detectPromptHardeningSignals(
  input: string,
  blockThreshold = 50,
): PromptHardeningResult {
  if (!input) {
    return { sanitized: "", findings: [], riskScore: 0, blocked: false };
  }

  const lines = input.split("\n");
  const findings: PromptHardeningFinding[] = [];
  let riskScore = 0;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    for (const rule of HARDENING_RULES) {
      if (rule.regex.test(line)) {
        findings.push({
          kind: rule.kind,
          cwe: "CWE-74",
          lineNumber: i + 1,
          patternId: rule.id,
          weight: rule.weight,
        });
        riskScore += rule.weight;
      }
    }
  }

  riskScore = Math.min(100, riskScore);
  return {
    sanitized: escapePromptDelimiters(input),
    findings,
    riskScore,
    blocked: riskScore >= blockThreshold,
  };
}
