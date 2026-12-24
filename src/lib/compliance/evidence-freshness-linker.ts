export type EvidenceFreshnessStatus = "FRESH" | "STALE" | "MISSING_EVIDENCE";

export interface ControlEvidenceRecord {
  controlId: string;
  collectedAtMs: number;
  artifactHash?: string;
}

export interface ControlFreshnessAudit {
  controlId: string;
  status: EvidenceFreshnessStatus;
  ageMs: number | null;
  expiresAtMs: number | null;
}

export interface VexStatementLike {
  id: string;
  findingFingerprint: string;
  status: "not_affected" | "fixed" | "under_investigation" | "affected";
  justification?: string;
}

export interface SarifFindingLike {
  id: string;
  fingerprint: string;
  severity: string;
}

export interface SarifVexProvenanceReport {
  linkedPairs: Array<{ findingId: string; fingerprint: string; vexId: string; vexStatus: string }>;
  orphanedVexIds: string[];
  unjustifiedHighFindingIds: string[];
}

export function verifyControlEvidenceFreshness(
  controlIds: readonly string[],
  evidenceRecords: readonly ControlEvidenceRecord[],
  options: { maxAgeMs?: number; nowMs?: number } = {},
): ControlFreshnessAudit[] {
  const maxAgeMs = Math.max(60_000, options.maxAgeMs ?? 30 * 24 * 60 * 60 * 1000);
  const nowMs = options.nowMs ?? Date.now();

  const latestByControl = new Map<string, ControlEvidenceRecord>();
  for (const rec of evidenceRecords) {
    const existing = latestByControl.get(rec.controlId);
    if (!existing || rec.collectedAtMs > existing.collectedAtMs) {
      latestByControl.set(rec.controlId, rec);
    }
  }

  return controlIds.map((controlId) => {
    const rec = latestByControl.get(controlId);
    if (!rec) {
      return {
        controlId,
        status: "MISSING_EVIDENCE",
        ageMs: null,
        expiresAtMs: null,
      };
    }

    const ageMs = Math.max(0, nowMs - rec.collectedAtMs);
    const expiresAtMs = rec.collectedAtMs + maxAgeMs;
    return {
      controlId,
      status: ageMs > maxAgeMs ? "STALE" : "FRESH",
      ageMs,
      expiresAtMs,
    };
  });
}

export function linkSarifVexProvenance(
  findings: readonly SarifFindingLike[],
  vexStatements: readonly VexStatementLike[],
): SarifVexProvenanceReport {
  const findingByFp = new Map<string, SarifFindingLike>();
  for (const f of findings) {
    findingByFp.set(f.fingerprint, f);
  }

  const vexByFp = new Map<string, VexStatementLike>();
  const orphanedVexIds: string[] = [];

  for (const vex of vexStatements) {
    vexByFp.set(vex.findingFingerprint, vex);
    if (!findingByFp.has(vex.findingFingerprint)) {
      orphanedVexIds.push(vex.id);
    }
  }

  const linkedPairs: SarifVexProvenanceReport["linkedPairs"] = [];
  const unjustifiedHighFindingIds: string[] = [];

  for (const f of findings) {
    const vex = vexByFp.get(f.fingerprint);
    if (vex) {
      linkedPairs.push({
        findingId: f.id,
        fingerprint: f.fingerprint,
        vexId: vex.id,
        vexStatus: vex.status,
      });
    } else {
      const sev = f.severity.trim().toUpperCase();
      if (sev === "CRITICAL" || sev === "HIGH") {
        unjustifiedHighFindingIds.push(f.id);
      }
    }
  }

  return {
    linkedPairs,
    orphanedVexIds,
    unjustifiedHighFindingIds,
  };
}
