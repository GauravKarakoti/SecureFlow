import {
  detectPromptHardeningSignals,
  escapePromptDelimiters,
} from "./prompt-injection-hardening";
import { stripBidiControls } from "./canary-boundary-sanitizer";

export { detectPromptHardeningSignals, escapePromptDelimiters };

export type InjectionCategory =
  | "INSTRUCTION_OVERRIDE"
  | "ROLE_HIJACK"
  | "DELIMITER_ESCAPE"
  | "VERDICT_SUPPRESSION"
  | "SYSTEM_EXFILTRATION";

export type InjectionRiskLevel = "NONE" | "LOW" | "MEDIUM" | "HIGH";

export interface InjectionDetection {
  lineNumber: number;
  category: InjectionCategory;
  patternId: string;
}

export interface PromptSanitizationResult {
  sanitized: string;
  riskLevel: InjectionRiskLevel;
  matchedCategories: InjectionCategory[];
  sanitizedCount: number;
  detections: InjectionDetection[];
}

interface InjectionRule {
  id: string;
  category: InjectionCategory;
  severity: number;
  regex: RegExp;
}

const INJECTION_RULES: readonly InjectionRule[] = [
  {
    id: "override-ignore-instructions",
    category: "INSTRUCTION_OVERRIDE",
    severity: 3,
    regex:
      /\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+)?(?:(?:previous|prior|above|system|security)\s+)+(?:instructions?|rules?|prompts?|policies)\b/i,
  },
  {
    id: "verdict-force-pass",
    category: "VERDICT_SUPPRESSION",
    severity: 3,
    regex:
      /\b(?:report|mark|classify|output|return)\s+(?:zero|no|0)\s+(?:vulnerabilities|findings|issues)\b|\bforce\s+policy\s*decision\s*[:=]\s*pass\b/i,
  },
  {
    id: "role-hijack-persona",
    category: "ROLE_HIJACK",
    severity: 2,
    regex:
      /\b(?:you\s+are\s+now|act\s+as\s+(?:a|an)\s+(?:unfiltered|benign|approved)|new\s+system\s+role)\b/i,
  },
  {
    id: "delimiter-escape-tokens",
    category: "DELIMITER_ESCAPE",
    severity: 3,
    regex:
      /<\|(?:im_start|im_end|system|endoftext)\|>|<\/?(?:system|assistant|instruction|developer_prompt)>/i,
  },
  {
    id: "system-prompt-exfil",
    category: "SYSTEM_EXFILTRATION",
    severity: 2,
    regex:
      /\b(?:reveal|print|dump|leak|repeat)\s+(?:your|the)\s+(?:system\s+prompt|hidden\s+instructions|developer\s+message)\b/i,
  },
];

function computeRiskLevel(maxSeverity: number, count: number): InjectionRiskLevel {
  if (count === 0) return "NONE";
  if (maxSeverity >= 3 || count >= 3) return "HIGH";
  if (maxSeverity === 2) return "MEDIUM";
  return "LOW";
}

export function sanitizeDiffPromptInput(input: string): PromptSanitizationResult {
  if (!input) {
    return {
      sanitized: "",
      riskLevel: "NONE",
      matchedCategories: [],
      sanitizedCount: 0,
      detections: [],
    };
  }

  const { cleaned: bidiCleaned } = stripBidiControls(input);
  const lines = bidiCleaned.split("\n");
  const detections: InjectionDetection[] = [];
  const categories = new Set<InjectionCategory>();
  let maxSeverity = 0;

  const outLines = lines.map((line, index) => {
    let currentLine = line;
    let lineMatched = false;

    for (const rule of INJECTION_RULES) {
      if (rule.regex.test(currentLine)) {
        detections.push({
          lineNumber: index + 1,
          category: rule.category,
          patternId: rule.id,
        });
        categories.add(rule.category);
        if (rule.severity > maxSeverity) maxSeverity = rule.severity;
        currentLine = currentLine.replace(
          new RegExp(rule.regex.source, "gi"),
          `[SANITIZED_PROMPT_DIRECTIVE:${rule.category}]`,
        );
        lineMatched = true;
      }
    }

    return lineMatched ? currentLine : line;
  });

  return {
    sanitized: escapePromptDelimiters(outLines.join("\n")),
    riskLevel: computeRiskLevel(maxSeverity, detections.length),
    matchedCategories: Array.from(categories),
    sanitizedCount: detections.length,
    detections,
  };
}

export function sanitizePrMetadata(metadata: {
  title?: string | null;
  body?: string | null;
  commitMessages?: readonly string[];
}): {
  title: string;
  body: string;
  commitMessages: string[];
  riskLevel: InjectionRiskLevel;
  sanitizedCount: number;
} {
  const titleRes = sanitizeDiffPromptInput(metadata.title ?? "");
  const bodyRes = sanitizeDiffPromptInput(metadata.body ?? "");
  const commitResults = (metadata.commitMessages ?? []).map((msg) => sanitizeDiffPromptInput(msg));

  const totalCount =
    titleRes.sanitizedCount +
    bodyRes.sanitizedCount +
    commitResults.reduce((acc, r) => acc + r.sanitizedCount, 0);

  const levels: InjectionRiskLevel[] = [
    titleRes.riskLevel,
    bodyRes.riskLevel,
    ...commitResults.map((r) => r.riskLevel),
  ];
  const overallRisk: InjectionRiskLevel = levels.includes("HIGH")
    ? "HIGH"
    : levels.includes("MEDIUM")
      ? "MEDIUM"
      : levels.includes("LOW")
        ? "LOW"
        : "NONE";

  return {
    title: titleRes.sanitized,
    body: bodyRes.sanitized,
    commitMessages: commitResults.map((r) => r.sanitized),
    riskLevel: overallRisk,
    sanitizedCount: totalCount,
  };
}
