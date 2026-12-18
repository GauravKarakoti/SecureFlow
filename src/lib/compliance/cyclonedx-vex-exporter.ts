/**
 * CycloneDX 1.5 VEX statement exporter & OpenVEX-to-CycloneDX converter (#2816).
 */
import { createHash } from "node:crypto";
import type { OpenVexDocument, OpenVexStatus } from "./vex-exporter";

export type CycloneDxVexState =
  | "not_affected"
  | "resolved"
  | "exploitable"
  | "in_triage";

export interface CycloneDxVexVulnerability {
  id: string;
  description?: string;
  analysis: {
    state: CycloneDxVexState;
    justification?: string;
    detail?: string;
  };
  affects: Array<{ ref: string }>;
}

export interface CycloneDxVexDocument {
  bomFormat: "CycloneDX";
  specVersion: "1.5";
  serialNumber: string;
  version: number;
  metadata: {
    timestamp: string;
    tools: Array<{ vendor: string; name: string; version: string }>;
  };
  vulnerabilities: CycloneDxVexVulnerability[];
}

export function mapOpenVexStatusToCycloneDx(
  status: OpenVexStatus,
): CycloneDxVexState {
  switch (status) {
    case "not_affected":
      return "not_affected";
    case "fixed":
      return "resolved";
    case "affected":
      return "exploitable";
    case "under_investigation":
    default:
      return "in_triage";
  }
}

export function convertOpenVexToCycloneDxVex(
  doc: OpenVexDocument,
): CycloneDxVexDocument {
  const vulnerabilities: CycloneDxVexVulnerability[] = doc.statements.map((stmt) => ({
    id: stmt.vulnerability.name,
    ...(stmt.vulnerability.description
      ? { description: stmt.vulnerability.description }
      : {}),
    analysis: {
      state: mapOpenVexStatusToCycloneDx(stmt.status),
      ...(stmt.justification ? { justification: stmt.justification } : {}),
      ...(stmt.impact_statement ? { detail: stmt.impact_statement } : {}),
    },
    affects: stmt.products.map((p) => ({
      ref: p.identifiers?.purl ?? p["@id"],
    })),
  }));

  const digest = createHash("sha256")
    .update(JSON.stringify({ timestamp: doc.timestamp, vulnerabilities }))
    .digest("hex")
    .slice(0, 32);

  const serialNumber = `urn:uuid:${digest.slice(0, 8)}-${digest.slice(8, 12)}-4${digest.slice(13, 16)}-a${digest.slice(17, 20)}-${digest.slice(20, 32)}`;

  return {
    bomFormat: "CycloneDX",
    specVersion: "1.5",
    serialNumber,
    version: doc.version,
    metadata: {
      timestamp: doc.timestamp,
      tools: [
        {
          vendor: "SecureFlow",
          name: "SecureFlow Compliance Engine",
          version: "1.0.0",
        },
      ],
    },
    vulnerabilities,
  };
}
