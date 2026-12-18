import { describe, expect, it } from "vitest";
import {
  exportCycloneDxVexDocument,
  exportOpenVexDocument,
} from "./vex-exporter";
import { mapOpenVexStatusToCycloneDx } from "./cyclonedx-vex-exporter";

describe("cyclonedx-vex-exporter (#2816)", () => {
  it("maps OpenVEX statuses to CycloneDX 1.5 VEX analysis states", () => {
    expect(mapOpenVexStatusToCycloneDx("not_affected")).toBe("not_affected");
    expect(mapOpenVexStatusToCycloneDx("fixed")).toBe("resolved");
    expect(mapOpenVexStatusToCycloneDx("affected")).toBe("exploitable");
    expect(mapOpenVexStatusToCycloneDx("under_investigation")).toBe("in_triage");
  });

  it("exports valid CycloneDX 1.5 VEX JSON from triage verdict inputs", () => {
    const inputs = [
      {
        vulnerabilityId: "CVE-2024-1111",
        triageStatus: "FALSE_POSITIVE",
        justification: "vulnerable_code_not_in_execute_path" as const,
        productPurl: "pkg:npm/lodash@4.17.21",
      },
      {
        vulnerabilityId: "CVE-2024-2222",
        triageStatus: "RESOLVED",
        productPurl: "pkg:npm/axios@1.7.0",
      },
    ];

    const openVex = exportOpenVexDocument(inputs, {
      timestamp: "2026-12-15T00:00:00.000Z",
    });
    expect(openVex.statements).toHaveLength(2);

    const cdx = exportCycloneDxVexDocument(inputs, {
      timestamp: "2026-12-15T00:00:00.000Z",
    });
    expect(cdx.bomFormat).toBe("CycloneDX");
    expect(cdx.specVersion).toBe("1.5");
    expect(cdx.serialNumber).toMatch(/^urn:uuid:/);
    expect(cdx.vulnerabilities).toHaveLength(2);
    expect(cdx.vulnerabilities[0].analysis.state).toBe("not_affected");
    expect(cdx.vulnerabilities[0].affects[0].ref).toBe("pkg:npm/lodash@4.17.21");
    expect(cdx.vulnerabilities[1].analysis.state).toBe("resolved");
  });
});
