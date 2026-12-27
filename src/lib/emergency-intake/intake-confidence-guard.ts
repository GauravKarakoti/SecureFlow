export type IntakeEscalationTier =
  | "AUTO_ESCALATE"
  | "HUMAN_TRIAGE"
  | "LOW_CONFIDENCE_ARCHIVE";

export interface IntakeRedactionResult {
  sanitizedText: string;
  redactedCount: number;
  redactedTypes: string[];
}

export interface AdvisoryConfidenceSignals {
  cveExactMatch: boolean;
  packageEcosystemMatch: boolean;
  cweAligned: boolean;
  corroboratingSources?: number;
}

export interface CalibratedConfidenceResult {
  confidence: number;
  tier: IntakeEscalationTier;
}

export function redactIntakePiiAndSecrets(rawText: string): IntakeRedactionResult {
  if (!rawText) {
    return { sanitizedText: "", redactedCount: 0, redactedTypes: [] };
  }

  let text = rawText;
  let redactedCount = 0;
  const types = new Set<string>();

  const replaceCounted = (regex: RegExp, replacement: string, label: string) => {
    text = text.replace(regex, () => {
      redactedCount += 1;
      types.add(label);
      return replacement;
    });
  };

  replaceCounted(
    /\b(?:ghp|gho|ghs|sk_live|sk_test)_[A-Za-z0-9_]{12,}\b/g,
    "[REDACTED_TOKEN]",
    "TOKEN",
  );
  replaceCounted(/\bBearer\s+[A-Za-z0-9\-._~+/]+=*/gi, "Bearer [REDACTED_TOKEN]", "BEARER");
  replaceCounted(
    /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    "[REDACTED_EMAIL]",
    "EMAIL",
  );
  replaceCounted(
    /(?:\+?\d{1,3}[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}\b/g,
    "[REDACTED_PHONE]",
    "PHONE",
  );

  return {
    sanitizedText: text,
    redactedCount,
    redactedTypes: Array.from(types).sort(),
  };
}

export function calibrateAdvisoryConfidence(
  signals: AdvisoryConfidenceSignals,
): CalibratedConfidenceResult {
  let score = 0.1;
  if (signals.cveExactMatch) score += 0.4;
  if (signals.packageEcosystemMatch) score += 0.3;
  if (signals.cweAligned) score += 0.15;
  const extraSources = Math.max(0, Math.min(2, signals.corroboratingSources ?? 0));
  score += extraSources * 0.05;

  const confidence = Number(Math.min(1, score).toFixed(2));
  let tier: IntakeEscalationTier = "LOW_CONFIDENCE_ARCHIVE";
  if (confidence >= 0.8) {
    tier = "AUTO_ESCALATE";
  } else if (confidence >= 0.5) {
    tier = "HUMAN_TRIAGE";
  }

  return { confidence, tier };
}
