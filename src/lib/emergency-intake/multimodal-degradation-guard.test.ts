import { describe, expect, it } from "vitest";
import {
  buildDegradedEmergencyFallbackPlan,
  verifyMediaBufferIntegrity,
} from "./multimodal-degradation-guard";
import { summarizeAdvisoryDegradedFallback } from "./advisory-matcher";
import { validateLifeSavingAction } from "./orchestrator";

describe("multimodal attachment entropy/MIME verifier & circuit-degraded MCP fallback planner (#3369)", () => {
  it("validates PNG/JPEG/WAV magic headers, rejects SVG/PE spoofs, and avoids breaking base64 quartets", () => {
    const pngHeader = Buffer.concat([
      Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
      Buffer.alloc(3500, 0x2a),
    ]);
    const validPng = verifyMediaBufferIntegrity(pngHeader, "image/png", "image", {
      maxBase64Chars: 4000,
      requireKnownMagic: true,
    });
    expect(validPng.valid).toBe(true);
    expect(validPng.detectedSignature).toBe("png");
    expect(validPng.truncated).toBe(true);
    expect(validPng.safeBase64.length % 4).toBe(0);
    expect(validPng.safeBase64.length).toBeLessThanOrEqual(4000);

    const svgSpoof = Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>');
    const rejectedSvg = verifyMediaBufferIntegrity(svgSpoof, "image/png", "image");
    expect(rejectedSvg.valid).toBe(false);
    expect(rejectedSvg.reason).toContain("Disguised HTML/SVG/XML");

    const peExecutable = Buffer.from([0x4d, 0x5a, 0x90, 0x00]);
    expect(verifyMediaBufferIntegrity(peExecutable, "audio/wav", "audio").valid).toBe(false);
  });

  it("produces schema-valid degraded fallback actions when MCP/LLM upstream fails", () => {
    const plan = buildDegradedEmergencyFallbackPlan({
      rawText: "Leaked credential in payment gateway service under active probe",
      advisoryId: "CVE-2026-9001",
      advisorySeverity: "CRITICAL",
      impacts: [
        {
          repositoryName: "acme/payment-gateway",
          matchedVersions: ["2.1.0"],
          exposureScore: 150,
        },
      ],
      failureReason: "Groq API 503",
    });

    const validated = validateLifeSavingAction(plan);
    expect(validated.action).toBe("CREDENTIAL_REVOCATION");
    expect(validated.target).toBe("acme_payment-gateway");
    expect((validated.metadata as Record<string, unknown>).degradedMode).toBe(true);
  });

  it("integrates into advisory-matcher degraded blast-radius synthesis", () => {
    const summary = summarizeAdvisoryDegradedFallback(
      {
        advisoryId: "GHSA-crit-1234",
        ecosystem: "npm",
        packageName: "lodash",
        affectedRange: "<4.17.21",
        severity: "CRITICAL",
      },
      [
        {
          repositoryId: "repo-1",
          repositoryName: "org/checkout",
          criticalityWeight: 2,
          dependencies: [{ ecosystem: "npm", name: "lodash", version: "4.17.20" }],
        },
      ],
      "MCP timeout",
    );

    expect(summary.impacts).toHaveLength(1);
    expect(summary.fallbackAction.action).toBe("ISOLATE");
    expect(summary.fallbackAction.target).toBe("org_checkout");
  });
});
