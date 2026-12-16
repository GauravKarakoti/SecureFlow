/**
 * CLI SARIF 2.1.0 CI gate negotiator with fail-on severity thresholds
 * and baseline suppression filtering (#2788).
 */

export type CliFailOnThreshold = "critical" | "high" | "medium" | "low" | "none";

export interface CliFindingLike {
  type?: string;
  severity?: string;
  title?: string;
  description?: string;
  file?: string;
  fileLocation?: string;
  line?: number;
  lineStart?: number;
  cwe?: string;
  fingerprint?: string;
  dynamicFingerprint?: string;
}

export interface CliGateEvaluation<T extends CliFindingLike = CliFindingLike> {
  exitCode: 0 | 1;
  passed: boolean;
  failOn: CliFailOnThreshold;
  violationCount: number;
  unsuppressedFindings: T[];
}

const SEVERITY_RANK: Record<string, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
  INFO: 0,
};

const THRESHOLD_MIN_RANK: Record<CliFailOnThreshold, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  none: 99,
};

export function normalizeFailOnThreshold(
  raw: string | null | undefined,
): CliFailOnThreshold {
  const norm = (raw ?? "high").trim().toLowerCase();
  if (
    norm === "critical" ||
    norm === "high" ||
    norm === "medium" ||
    norm === "low" ||
    norm === "none"
  ) {
    return norm;
  }
  return "high";
}

export function evaluateCliGate<T extends CliFindingLike>(input: {
  findings: readonly T[];
  failOn?: string | null;
  suppressedFingerprints?: ReadonlySet<string>;
}): CliGateEvaluation<T> {
  const failOn = normalizeFailOnThreshold(input.failOn);
  const minRank = THRESHOLD_MIN_RANK[failOn];
  const suppressed = input.suppressedFingerprints;

  const unsuppressedFindings = suppressed
    ? input.findings.filter((f) => {
        const fp = f.dynamicFingerprint ?? f.fingerprint;
        return !fp || !suppressed.has(fp);
      })
    : [...input.findings];

  const violations = unsuppressedFindings.filter((f) => {
    const rank = SEVERITY_RANK[String(f.severity ?? "MEDIUM").toUpperCase()] ?? 2;
    return rank >= minRank;
  });

  const passed = violations.length === 0;
  return {
    exitCode: passed ? 0 : 1,
    passed,
    failOn,
    violationCount: violations.length,
    unsuppressedFindings,
  };
}

export function buildCliSarifReport(input: {
  findings: readonly CliFindingLike[];
  toolVersion?: string;
}) {
  const rulesMap = new Map<
    string,
    { id: string; name: string; shortDescription: { text: string } }
  >();

  const results = input.findings.map((f) => {
    const ruleId = f.cwe || f.type || "SECUREFLOW_FINDING";
    if (!rulesMap.has(ruleId)) {
      rulesMap.set(ruleId, {
        id: ruleId,
        name: f.type || ruleId,
        shortDescription: { text: f.title || f.description || ruleId },
      });
    }
    const sev = String(f.severity ?? "MEDIUM").toUpperCase();
    const level =
      sev === "CRITICAL" || sev === "HIGH"
        ? "error"
        : sev === "MEDIUM"
          ? "warning"
          : "note";
    const uri = (f.fileLocation ?? f.file ?? "unknown").replace(/\\/g, "/");
    const startLine = Math.max(1, Math.floor(f.lineStart ?? f.line ?? 1));
    const fp = f.dynamicFingerprint ?? f.fingerprint;

    return {
      ruleId,
      level,
      message: { text: f.description || f.title || "Security finding detected" },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri },
            region: { startLine },
          },
        },
      ],
      ...(fp ? { partialFingerprints: { primaryLocationLineHash: fp } } : {}),
    };
  });

  return {
    $schema:
      "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
    version: "2.1.0" as const,
    runs: [
      {
        tool: {
          driver: {
            name: "SecureFlow",
            version: input.toolVersion ?? "1.0.0",
            rules: Array.from(rulesMap.values()),
          },
        },
        results,
      },
    ],
  };
}
