import {
  verifyControlEvidenceFreshness,
  type ControlEvidenceRecord,
  type ControlFreshnessAudit,
} from "./evidence-freshness-linker";

export type ComplianceFramework = "SOC2" | "ISO27001" | "PCI_DSS_V4";
export type ControlPosture = "PASS" | "WARN" | "FAIL";

export interface ComplianceControlDefinition {
  framework: ComplianceFramework;
  controlId: string;
  title: string;
  cwes: readonly string[];
}

export interface ComplianceFindingInput {
  id: string;
  cwe?: string | null;
  severity: string;
  status?: string;
  slaBreached?: boolean;
  fingerprint?: string | null;
}

export interface ControlAssessment {
  framework: ComplianceFramework;
  controlId: string;
  title: string;
  posture: ControlPosture;
  findingCount: number;
  openBlockerCount: number;
  slaBreachCount: number;
  evidenceRefs: string[];
}

export interface ComplianceEvidenceBundle {
  schemaVersion: "1.0.0";
  frameworks: ComplianceFramework[];
  summary: {
    totalControls: number;
    passCount: number;
    warnCount: number;
    failCount: number;
    totalFindingsMapped: number;
  };
  controls: ControlAssessment[];
}

export const COMPLIANCE_CONTROL_CATALOG: readonly ComplianceControlDefinition[] = [
  {
    framework: "SOC2",
    controlId: "CC6.1",
    title: "Logical Access and Credential Protection",
    cwes: ["CWE-287", "CWE-306", "CWE-798", "CWE-259", "CWE-522"],
  },
  {
    framework: "SOC2",
    controlId: "CC6.6",
    title: "Input Validation and Boundary Protection",
    cwes: ["CWE-89", "CWE-79", "CWE-78", "CWE-22", "CWE-918", "CWE-94"],
  },
  {
    framework: "SOC2",
    controlId: "CC7.1",
    title: "Vulnerability Detection and Remediation Monitoring",
    cwes: ["CWE-1104", "CWE-1395", "CWE-400", "CWE-1333"],
  },
  {
    framework: "ISO27001",
    controlId: "A.8.24",
    title: "Use of Cryptography",
    cwes: ["CWE-327", "CWE-328", "CWE-326", "CWE-330", "CWE-798"],
  },
  {
    framework: "ISO27001",
    controlId: "A.8.28",
    title: "Secure Coding",
    cwes: ["CWE-89", "CWE-79", "CWE-78", "CWE-22", "CWE-918", "CWE-502"],
  },
  {
    framework: "ISO27001",
    controlId: "A.8.8",
    title: "Management of Technical Vulnerabilities",
    cwes: ["CWE-1104", "CWE-1395", "CWE-287"],
  },
  {
    framework: "PCI_DSS_V4",
    controlId: "Req 3.5",
    title: "Protect Stored Account Data and Cryptographic Keys",
    cwes: ["CWE-798", "CWE-327", "CWE-328", "CWE-312"],
  },
  {
    framework: "PCI_DSS_V4",
    controlId: "Req 6.2",
    title: "Bespoke and Custom Software Security",
    cwes: ["CWE-89", "CWE-79", "CWE-78", "CWE-22", "CWE-918", "CWE-287"],
  },
  {
    framework: "PCI_DSS_V4",
    controlId: "Req 6.3",
    title: "Security Vulnerabilities Identified and Addressed",
    cwes: ["CWE-1104", "CWE-1395", "CWE-400"],
  },
];

function normalizeCweId(raw: string | null | undefined): string {
  if (!raw) return "";
  const match = String(raw)
    .toUpperCase()
    .match(/CWE-(\d+)/);
  return match ? `CWE-${match[1]}` : "";
}

function isClosedStatus(status: string | undefined): boolean {
  const st = String(status ?? "OPEN").toUpperCase();
  return st === "FIXED" || st === "RESOLVED" || st === "FALSE_POSITIVE";
}

export function mapCweToControls(cwe: string | null | undefined): ComplianceControlDefinition[] {
  const norm = normalizeCweId(cwe);
  if (!norm) return [];
  return COMPLIANCE_CONTROL_CATALOG.filter((ctrl) => ctrl.cwes.includes(norm));
}

export function buildComplianceEvidenceBundle(
  findings: readonly ComplianceFindingInput[],
  options?: { frameworks?: readonly ComplianceFramework[] },
): ComplianceEvidenceBundle {
  const activeFrameworks = new Set<ComplianceFramework>(
    options?.frameworks && options.frameworks.length > 0
      ? options.frameworks
      : ["SOC2", "ISO27001", "PCI_DSS_V4"],
  );

  const selectedCatalog = COMPLIANCE_CONTROL_CATALOG.filter((c) =>
    activeFrameworks.has(c.framework),
  );
  const controlBuckets = new Map<
    string,
    {
      def: ComplianceControlDefinition;
      findingCount: number;
      openBlockerCount: number;
      slaBreachCount: number;
      evidenceRefs: Set<string>;
    }
  >();

  for (const def of selectedCatalog) {
    controlBuckets.set(`${def.framework}:${def.controlId}`, {
      def,
      findingCount: 0,
      openBlockerCount: 0,
      slaBreachCount: 0,
      evidenceRefs: new Set<string>(),
    });
  }

  let totalFindingsMapped = 0;

  for (const finding of findings) {
    const matched = mapCweToControls(finding.cwe).filter((c) => activeFrameworks.has(c.framework));
    if (matched.length === 0) continue;
    totalFindingsMapped += 1;

    const sev = String(finding.severity || "").toUpperCase();
    const open = !isClosedStatus(finding.status);
    const isBlocker = open && (sev === "CRITICAL" || sev === "HIGH");
    const ref = finding.fingerprint || finding.id;

    for (const ctrl of matched) {
      const bucket = controlBuckets.get(`${ctrl.framework}:${ctrl.controlId}`)!;
      bucket.findingCount += 1;
      if (isBlocker) bucket.openBlockerCount += 1;
      if (open && finding.slaBreached) bucket.slaBreachCount += 1;
      if (ref) bucket.evidenceRefs.add(ref);
    }
  }

  const controls: ControlAssessment[] = [];
  let passCount = 0;
  let warnCount = 0;
  let failCount = 0;

  for (const bucket of controlBuckets.values()) {
    let posture: ControlPosture = "PASS";
    if (bucket.openBlockerCount > 0 || bucket.slaBreachCount > 0) {
      posture = "FAIL";
      failCount += 1;
    } else if (bucket.findingCount > 0) {
      posture = "WARN";
      warnCount += 1;
    } else {
      passCount += 1;
    }

    controls.push({
      framework: bucket.def.framework,
      controlId: bucket.def.controlId,
      title: bucket.def.title,
      posture,
      findingCount: bucket.findingCount,
      openBlockerCount: bucket.openBlockerCount,
      slaBreachCount: bucket.slaBreachCount,
      evidenceRefs: Array.from(bucket.evidenceRefs).sort(),
    });
  }

  controls.sort((a, b) =>
    `${a.framework}:${a.controlId}`.localeCompare(`${b.framework}:${b.controlId}`),
  );

  return {
    schemaVersion: "1.0.0",
    frameworks: Array.from(activeFrameworks).sort(),
    summary: {
      totalControls: controls.length,
      passCount,
      warnCount,
      failCount,
      totalFindingsMapped,
    },
    controls,
  };
}

export interface ComplianceEvidenceBundleWithFreshness extends ComplianceEvidenceBundle {
  freshness: ControlFreshnessAudit[];
}

export function assessComplianceControlFreshness(
  findings: readonly ComplianceFindingInput[],
  evidenceRecords: readonly ControlEvidenceRecord[],
  options: {
    frameworks?: readonly ComplianceFramework[];
    maxAgeMs?: number;
    nowMs?: number;
  } = {},
): ComplianceEvidenceBundleWithFreshness {
  const bundle = buildComplianceEvidenceBundle(findings, {
    frameworks: options.frameworks,
  });
  const freshness = verifyControlEvidenceFreshness(
    bundle.controls.map((c) => c.controlId),
    evidenceRecords,
    { maxAgeMs: options.maxAgeMs, nowMs: options.nowMs },
  );
  return {
    ...bundle,
    freshness,
  };
}
