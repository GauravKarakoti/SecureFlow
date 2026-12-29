import { describe, expect, it } from "vitest";
import {
  auditCycloneDxVexEntries,
  computeDeterministicSarifFingerprints,
  normalizeArtifactUri,
  normalizeSnippetForFingerprint,
  normalizeVexJustification,
} from "./sarif-vex-normalizer";
import { buildComplianceSarifDocument } from "./sarif-exporter";
import {
  convertOpenVexToCycloneDxVex,
  validateCycloneDxVexDocument,
} from "./cyclonedx-vex-exporter";
import { exportOpenVexDocument } from "./vex-exporter";

describe("deterministic SARIF v2.1.0 fingerprint normalizer & CycloneDX VEX justification validator", () => {
  it("normalizes Windows paths, leading prefixes, and CRLF snippets identically across platforms", () => {
    expect(normalizeArtifactUri(".\\src\\api\\\\query.ts")).toBe("src/api/query.ts");
    expect(normalizeArtifactUri("/a/b/../src/index.ts")).toBe("a/src/index.ts");

    const winFp = computeDeterministicSarifFingerprints({
      ruleId: "SECUREFLOW-VULNERABILITY-HIGH",
      uri: ".\\src\\api\\query.ts",
      lineStart: 42,
      codeSnippet: "const x = 1;  \r\nconst y = 2;\t\r\n",
    });
    const nixFp = computeDeterministicSarifFingerprints({
      ruleId: "SECUREFLOW-VULNERABILITY-HIGH",
      uri: "src/api/query.ts",
      lineStart: 42,
      codeSnippet: "const x = 1;\nconst y = 2;\n",
    });

    expect(winFp.lineHash).toBe(nixFp.lineHash);
    expect(winFp.partialFingerprints).toEqual(nixFp.partialFingerprints);
    expect(normalizeSnippetForFingerprint("a \r\nb\t\n")).toBe("a\nb");
  });

  it("produces deterministic SARIF 2.1.0 URIs, fingerprints, and tie-broken sort order", () => {
    const sarif = buildComplianceSarifDocument([
      {
        type: "VULNERABILITY",
        severity: "HIGH",
        fileLocation: ".\\src\\z.ts",
        lineStart: 10,
        codeSnippet: "eval(x)\r\n",
      },
      {
        type: "VULNERABILITY",
        severity: "HIGH",
        fileLocation: "src/a.ts",
        lineStart: 5,
        codeSnippet: "eval(x)\n",
      },
    ]);

    const results = sarif.runs[0]!.results;
    expect(results).toHaveLength(2);
    expect(results[0]!.locations[0]!.physicalLocation.artifactLocation.uri).toBe("src/a.ts");
    expect(results[1]!.locations[0]!.physicalLocation.artifactLocation.uri).toBe("src/z.ts");
    expect(results[0]!.partialFingerprints?.primaryLocationLineHash).toBe(
      results[1]!.partialFingerprints?.primaryLocationLineHash,
    );
  });

  it("translates OpenVEX justifications to CycloneDX 1.5 canonical enums and catches invalid entries", () => {
    const mapped = normalizeVexJustification(
      "vulnerable_code_not_in_execute_path",
      "not_affected",
    );
    expect(mapped.valid).toBe(true);
    expect(mapped.canonicalJustification).toBe("code_not_reachable");
    expect(mapped.mappedFromOpenVex).toBe(true);

    const invalid = normalizeVexJustification("totally_made_up_reason", "not_affected");
    expect(invalid.valid).toBe(false);

    const audit = auditCycloneDxVexEntries([
      {
        id: "CVE-2026-0001",
        analysis: { state: "not_affected" },
        affects: [{ ref: "pkg:npm/example@1.0.0" }],
      },
    ]);
    expect(audit.valid).toBe(false);
    expect(audit.issues[0]?.severity).toBe("ERROR");
  });

  it("integrates OpenVEX justification mapping and document validation into convertOpenVexToCycloneDxVex", () => {
    const openVex = exportOpenVexDocument(
      [
        {
          vulnerabilityId: "CVE-2025-9999",
          triageStatus: "FALSE_POSITIVE",
          justification: "vulnerable_code_not_in_execute_path",
          productPurl: "pkg:npm/lodash@4.17.21",
        },
      ],
      { timestamp: "2026-12-20T00:00:00.000Z" },
    );

    const cdx = convertOpenVexToCycloneDxVex(openVex);
    expect(cdx.vulnerabilities[0]?.analysis.justification).toBe("code_not_reachable");
    expect(validateCycloneDxVexDocument(cdx).valid).toBe(true);
  });
});
